import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { trace } from "@opentelemetry/api";
import { type ModelMessage, simulateReadableStream } from "ai";
import { MockLanguageModelV3 } from "ai/test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { runWithAiPayloadCapture } from "../observability";
import {
  type OtelTestHarness,
  requireSpan,
  startOtelTestHarness,
} from "../observability/testkit";
import { beginCompaction } from "./compactionTelemetry";
import {
  estimateMessageTokens,
  fitMessagesToContext,
} from "./contextManagement";
import { createNativeRolloutEvidenceCapture } from "./native-rollout-evidence";
import { parseResponsesSSE } from "./providers/pensarResponsesStream";

const state: { model?: MockLanguageModelV3 } = {};
vi.mock("./utils", async () => ({
  ...(await vi.importActual<typeof import("./utils")>("./utils")),
  getProviderModel: () => state.model,
}));
const { streamResponse } = await import("./ai");
const { CompactionRejectedError, createSummarizationStream } = await import(
  "./utils"
);

const MODEL = "claude-haiku-4-5";
const usage = {
  inputTokens: { total: 100, noCache: 100, cacheRead: 0, cacheWrite: 0 },
  outputTokens: { total: 10, text: 10, reasoning: undefined },
};

function model() {
  return new MockLanguageModelV3({
    modelId: MODEL,
    doGenerate: async () => ({
      content: [{ type: "text", text: "A compact summary" }],
      finishReason: { unified: "stop", raw: "stop" },
      usage,
      warnings: [],
    }),
    doStream: async () => ({
      stream: simulateReadableStream({
        chunks: [
          { type: "text-start", id: "t" },
          { type: "text-delta", id: "t", delta: "A compact summary" },
          { type: "text-end", id: "t" },
          {
            type: "finish",
            finishReason: { unified: "stop", raw: "stop" },
            usage,
          },
        ],
      }),
    }),
  });
}

const SUMMARIZE_FN = "apex.context.summarize";

// Summary and resumed turn both arrive via doStream; the instruction separates them.
function isSummaryCall(options: { prompt: unknown }): boolean {
  return JSON.stringify(options.prompt).includes("Compact this conversation");
}

// By functionId, not span name, so it survives a streaming/one-shot switch.
function summarySpan<
  T extends { name: string; attributes: Record<string, unknown> },
>(spans: readonly T[]): T | undefined {
  return spans.find(
    (span) =>
      span.name.endsWith(".doStream") &&
      span.attributes["ai.telemetry.functionId"] === SUMMARIZE_FN,
  );
}

async function drain(stream: { fullStream: AsyncIterable<unknown> }) {
  for await (const _part of stream.fullStream) {
    /* consume the SDK lifecycle */
  }
}

function toolHistory(length = 10): ModelMessage[] {
  return Array.from({ length }, (_, i) => [
    {
      role: "assistant",
      content: [
        {
          type: "tool-call",
          toolName: "probe",
          toolCallId: `c${i}`,
          input: {},
        },
      ],
    },
    {
      role: "tool",
      content: [
        {
          type: "tool-result",
          toolName: "probe",
          toolCallId: `c${i}`,
          output: { type: "text", value: "evidence ".repeat(2000) },
        },
      ],
    },
  ]).flat() as ModelMessage[];
}

describe("compaction observability", () => {
  let otel: OtelTestHarness;
  let directory: string;
  beforeEach(() => {
    otel = startOtelTestHarness();
    directory = mkdtempSync(join(tmpdir(), "apex-compaction-"));
    state.model = model();
  });
  afterEach(async () => {
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
    await otel.shutdown();
    rmSync(directory, { recursive: true, force: true });
  });
  const context = {
    trigger: "proactive" as const,
    model: MODEL,
    sessionId: "ses_research",
  };

  it("records cascading reductions once, without changing their result", () => {
    const messages = toolHistory();
    const options = {
      contextWindow: 400,
      maxOutputTokens: 0,
      overheadTokens: 0,
      safetyMarginTokens: 0,
      sessionPath: directory,
    };
    const baseline = fitMessagesToContext(messages, options);
    const observed = fitMessagesToContext(messages, {
      ...options,
      telemetry: context,
    });
    const withoutReferenceIds = (messages: ModelMessage[]) =>
      JSON.stringify(messages).replace(
        /tool-output:[0-9a-f-]{36}/g,
        "tool-output:<opaque>",
      );
    expect(withoutReferenceIds(observed.messages)).toBe(
      withoutReferenceIds(baseline.messages),
    );
    expect(observed.estimatedInputTokens).toBe(baseline.estimatedInputTokens);
    const spans = otel.getFinishedSpans();
    expect(spans).toHaveLength(1);
    expect(spans[0]?.attributes).toMatchObject({
      "apex.compaction.method": "fit",
      "apex.compaction.trigger": "proactive",
      "apex.compaction.before.estimated_tokens":
        estimateMessageTokens(messages),
      "apex.compaction.after.estimated_tokens": observed.estimatedInputTokens,
      "apex.compaction.affected_results": 10,
      "apex.compaction.message_budget_tokens": 400,
    });
    const layers = JSON.parse(
      String(spans[0]?.attributes["apex.compaction.layers"]),
    );
    expect(layers.map((layer: { method: string }) => layer.method)).toContain(
      "truncate",
    );
    expect(layers.map((layer: { method: string }) => layer.method)).toContain(
      "snip",
    );
    expect(spans[0]?.attributes["ai.usage.inputTokens"]).toBeUndefined();
  });

  it("doesn't emit spans for a context that already fits", () => {
    const messages: ModelMessage[] = [{ role: "user", content: "small" }];
    const result = fitMessagesToContext(messages, {
      contextWindow: 20_000,
      maxOutputTokens: 100,
      telemetry: context,
    });
    expect(result.messages).toBe(messages);
    expect(otel.getFinishedSpans()).toEqual([]);
  });

  it("contains tracer failures without changing context fitting", () => {
    vi.spyOn(trace, "getTracer").mockImplementation(() => {
      throw new Error("exporter unavailable");
    });
    expect(() =>
      fitMessagesToContext(toolHistory(), {
        contextWindow: 400,
        maxOutputTokens: 0,
        overheadTokens: 0,
        safetyMarginTokens: 0,
        sessionPath: directory,
        telemetry: context,
      }),
    ).not.toThrow();
  });

  it("ends summarization before resuming and links the subsequent inference", async () => {
    const summaryModel = model();
    state.model = summaryModel;
    const stream = createSummarizationStream(
      [{ role: "user", content: "history" }],
      {
        prompt: "continue",
        model: MODEL,
        silent: true,
        sessionId: "ses_child",
      },
      summaryModel,
    );
    await drain(stream);
    const spans = otel.getFinishedSpans();
    const compaction = requireSpan(spans, "apex.context.compact");
    const summary = summarySpan(spans);
    const resumed = spans.find(
      (span) =>
        span.name === "ai.streamText" &&
        span.attributes["ai.telemetry.functionId"] !== SUMMARIZE_FN,
    );
    if (!resumed) throw new Error("no resumed agent-turn span");
    expect(compaction?.attributes).toMatchObject({
      "apex.compaction.outcome": "completed",
      "pensar.session.id": "ses_child",
    });
    for (const span of [summary, resumed]) {
      expect(span?.attributes["ai.telemetry.metadata.compactionSpanId"]).toBe(
        compaction?.spanContext().spanId,
      );
      expect(span?.attributes["ai.telemetry.metadata.compactionTraceId"]).toBe(
        compaction?.spanContext().traceId,
      );
    }
    expect(
      BigInt(compaction.endTime[0]) * 1_000_000_000n +
        BigInt(compaction.endTime[1]),
    ).toBeLessThanOrEqual(
      BigInt(resumed.startTime[0]) * 1_000_000_000n +
        BigInt(resumed.startTime[1]),
    );
  });

  it("preserves model-visible requests and call counts with telemetry enabled", async () => {
    const options = {
      prompt: "original task",
      model: MODEL,
      silent: true,
      messages: [
        { role: "user" as const, content: "irreducible ".repeat(100_000) },
      ],
    };
    await otel.shutdown();
    const baseline = model();
    state.model = baseline;
    await drain(streamResponse(options));
    otel = startOtelTestHarness();
    const observed = model();
    state.model = observed;
    const nativeOperations: string[] = [];
    const native = createNativeRolloutEvidenceCapture({
      enabled: true,
      runId: "run-compaction-parity",
      sink: {
        write: (envelope) => {
          nativeOperations.push(envelope.operationKind);
        },
      },
    });
    await native.run(() =>
      runWithAiPayloadCapture(true, () => drain(streamResponse(options))),
    );
    await native.flush();
    expect(nativeOperations).toEqual(["context.summarize", "agent.stream"]);
    expect(observed.doGenerateCalls.map((call) => call.prompt)).toEqual(
      baseline.doGenerateCalls.map((call) => call.prompt),
    );
    expect(observed.doStreamCalls.map((call) => call.prompt)).toEqual(
      baseline.doStreamCalls.map((call) => call.prompt),
    );
    expect(observed.doStreamCalls.map((call) => call.maxOutputTokens)).toEqual(
      baseline.doStreamCalls.map((call) => call.maxOutputTokens),
    );
  });

  it("honors the run-scoped payload gate without reading context or result evidence", () => {
    vi.stubEnv("AI_TRACE_RECORD_PAYLOADS", "true");
    const evidence = vi.fn(() => {
      throw new Error("must not read payloads");
    });
    runWithAiPayloadCapture(false, () => {
      const telemetry = beginCompaction("fit", context);
      telemetry?.capture("before", evidence);
      telemetry?.capture("after", evidence);
      telemetry?.result("1:0", evidence);
      telemetry?.finish("completed");
    });
    expect(evidence).not.toHaveBeenCalled();
    const span = requireSpan(otel.getFinishedSpans(), "apex.context.compact");
    for (const phase of ["before", "after", "results"]) {
      expect(span.attributes[`apex.compaction.evidence.${phase}.status`]).toBe(
        "disabled",
      );
      expect(
        span.attributes[`apex.compaction.evidence.${phase}.json`],
      ).toBeUndefined();
    }
  });

  it("captures the transformation and successful opaque saves", () => {
    const messages = toolHistory();
    const fitted = runWithAiPayloadCapture(true, () =>
      fitMessagesToContext(messages, {
        contextWindow: 400,
        maxOutputTokens: 0,
        overheadTokens: 0,
        safetyMarginTokens: 0,
        sessionPath: directory,
        system: "research system",
        telemetry: context,
      }),
    );
    const { attributes } = requireSpan(
      otel.getFinishedSpans(),
      "apex.context.compact",
    );
    expect(
      JSON.parse(String(attributes["apex.compaction.evidence.before.json"])),
    ).toEqual({ messages, system: "research system" });
    expect(
      JSON.parse(String(attributes["apex.compaction.evidence.after.json"])),
    ).toEqual({ messages: fitted.messages, system: "research system" });
    expect(attributes["apex.compaction.persistence.written"]).toBe(10);
    expect(attributes["apex.compaction.persistence.write_failed"]).toBe(0);
    const results = JSON.parse(
      String(attributes["apex.compaction.evidence.results.json"]),
    );
    expect(results).toHaveLength(10);
    expect(results[0]).toMatchObject({
      position: "1:0",
      toolCallId: "c0",
      method: "snip",
      preservation: "written",
      originalChars: 18_000,
    });
    expect(results[1]).toMatchObject({
      toolCallId: "c1",
      preservation: "written",
    });
    expect(
      readFileSync(
        join(
          directory,
          "logs",
          "tool-output",
          `${results[1].path.slice("tool-output:".length)}.txt`,
        ),
        "utf8",
      ),
    ).toBe("evidence ".repeat(2000));
    expect(attributes["apex.compaction.evidence.capture_ms"]).toEqual(
      expect.any(Number),
    );
  });

  it("records a failed save and stops without inventing a retained reference", () => {
    mkdirSync(join(directory, "logs"));
    writeFileSync(join(directory, "logs", "tool-output"), "blocked");
    expect(() =>
      fitMessagesToContext(toolHistory(), {
        contextWindow: 400,
        maxOutputTokens: 0,
        overheadTokens: 0,
        safetyMarginTokens: 0,
        sessionPath: directory,
        telemetry: context,
      }),
    ).toThrow("Referenced tool output is unavailable");
    const { attributes } = requireSpan(
      otel.getFinishedSpans(),
      "apex.context.compact",
    );
    expect(attributes["apex.compaction.persistence.written"]).toBe(0);
    expect(attributes["apex.compaction.persistence.write_failed"]).toBe(1);
  });

  it("does not treat old archive references or snipped outputs as verified files", () => {
    const options = {
      contextWindow: 6000,
      maxOutputTokens: 0,
      overheadTokens: 0,
      safetyMarginTokens: 0,
      sessionPath: directory,
    };
    const earlier = fitMessagesToContext(toolHistory(), options);
    runWithAiPayloadCapture(true, () =>
      fitMessagesToContext(earlier.messages, {
        ...options,
        contextWindow: 400,
        telemetry: context,
      }),
    );
    const attributes = requireSpan(
      otel.getFinishedSpans(),
      "apex.context.compact",
    ).attributes;
    const results = JSON.parse(
      String(attributes["apex.compaction.evidence.results.json"]),
    );
    expect(
      results.every(
        (result: { preservation: string }) =>
          result.preservation === "referenced_unverified",
      ),
    ).toBe(true);
    expect(attributes["apex.compaction.persistence.written"]).toBe(0);
    otel.exporter.reset();
    runWithAiPayloadCapture(true, () =>
      fitMessagesToContext(toolHistory(), {
        ...options,
        sessionPath: undefined,
        telemetry: context,
      }),
    );
    const snipped = requireSpan(
      otel.getFinishedSpans(),
      "apex.context.compact",
    );
    const unsaved = JSON.parse(
      String(snipped.attributes["apex.compaction.evidence.results.json"]),
    );
    expect(
      unsaved.every(
        (result: { preservation: string }) =>
          result.preservation === "not_persisted",
      ),
    ).toBe(true);
  });

  it("passes tool evidence to the summarizer and links its actual request and response", async () => {
    const summaryModel = model();
    state.model = summaryModel;
    const messages: ModelMessage[] = [
      ...toolHistory(),
      { role: "user", content: "continue researching" },
    ];
    await runWithAiPayloadCapture(true, () =>
      drain(
        createSummarizationStream(
          messages,
          {
            prompt: "original task",
            system: "research system",
            model: MODEL,
            silent: true,
          },
          summaryModel,
        ),
      ),
    );
    const spans = otel.getFinishedSpans();
    const compact = requireSpan(spans, "apex.context.compact");
    const before = JSON.parse(
      String(compact.attributes["apex.compaction.evidence.before.json"]),
    );
    expect(before).toEqual({
      messages,
      prompt: "original task",
      system: "research system",
    });
    const summary = summarySpan(spans);
    if (!summary) throw new Error("no summarizer model span");
    expect(summary.attributes["ai.prompt.messages"]).toContain(
      "continue researching",
    );
    expect(summary.attributes["ai.prompt.messages"]).toContain(
      "evidence evidence",
    );
    expect(summary.attributes["ai.response.text"]).toBe("A compact summary");
    expect(summary.attributes["ai.telemetry.metadata.compactionSpanId"]).toBe(
      compact.spanContext().spanId,
    );
    const after = JSON.parse(
      String(compact.attributes["apex.compaction.evidence.after.json"]),
    );
    expect(after.messages[0].content).toContain("A compact summary");
    // [0] is the summarization call; the resumed agent turn follows it.
    expect(summaryModel.doStreamCalls[1]?.prompt).toMatchObject([
      { role: "system", content: after.system },
      {
        role: "user",
        content: [{ type: "text", text: after.messages[0].content }],
      },
    ]);
  });

  it("marks withheld and failed evidence explicitly while allowing compaction to finish", () => {
    runWithAiPayloadCapture(true, () => {
      const compact = beginCompaction("summarize", context);
      compact?.capture("before", () => ({
        messages: "x".repeat(3 * 1024 * 1024),
      }));
      compact?.capture("after", () => {
        throw new Error("sensitive capture failure");
      });
      compact?.finish("completed");
    });
    const { attributes } = requireSpan(
      otel.getFinishedSpans(),
      "apex.context.compact",
    );
    expect(attributes["apex.compaction.outcome"]).toBe("completed");
    expect(attributes["apex.compaction.evidence.before.status"]).toBe(
      "truncated",
    );
    expect(attributes["apex.compaction.evidence.before.reason"]).toBe(
      "byte_limit",
    );
    expect(attributes["apex.compaction.evidence.before.json"]).toBeUndefined();
    expect(attributes["apex.compaction.evidence.after.status"]).toBe("failed");
    expect(JSON.stringify(attributes)).not.toContain(
      "sensitive capture failure",
    );
  });

  it("marks a partial affected-result list instead of claiming complete evidence", () => {
    runWithAiPayloadCapture(true, () =>
      fitMessagesToContext(toolHistory(300), {
        contextWindow: 30_000,
        maxOutputTokens: 0,
        overheadTokens: 0,
        safetyMarginTokens: 0,
        telemetry: context,
      }),
    );
    const { attributes } = requireSpan(
      otel.getFinishedSpans(),
      "apex.context.compact",
    );
    expect(attributes["apex.compaction.affected_results"]).toBeGreaterThan(256);
    expect(attributes["apex.compaction.evidence.results.status"]).toBe(
      "truncated",
    );
    expect(attributes["apex.compaction.evidence.results.reason"]).toBe(
      "result_limit",
    );
    expect(
      JSON.parse(String(attributes["apex.compaction.evidence.results.json"])),
    ).toHaveLength(256);
  });

  it("keeps concurrent subagent continuation links separate", async () => {
    const childModel = model();
    state.model = childModel;
    await Promise.all(
      ["ses_child_a", "ses_child_b"].map((sessionId) =>
        runWithAiPayloadCapture(sessionId === "ses_child_a", () =>
          drain(
            createSummarizationStream(
              [{ role: "user", content: sessionId }],
              { prompt: "continue", model: MODEL, silent: true, sessionId },
              childModel,
            ),
          ),
        ),
      ),
    );
    const spans = otel.getFinishedSpans();
    for (const sessionId of ["ses_child_a", "ses_child_b"]) {
      const compact = spans.find(
        (span) =>
          span.name === "apex.context.compact" &&
          span.attributes["pensar.session.id"] === sessionId,
      );
      const resumed = spans.find(
        (span) =>
          span.name === "ai.streamText" &&
          span.attributes["ai.telemetry.metadata.sessionId"] === sessionId,
      );
      expect(compact).toBeDefined();
      expect(
        compact?.attributes["apex.compaction.evidence.before.status"],
      ).toBe(sessionId === "ses_child_a" ? "available" : "disabled");
      expect(
        resumed?.attributes["ai.telemetry.metadata.compactionSpanId"],
      ).toBe(compact?.spanContext().spanId);
      expect(
        compact?.attributes["apex.compaction.previous_span_id"],
      ).toBeUndefined();
    }
  });

  it("summarizes over a stream, so a slow summary is never a silent connection", async () => {
    // A one-shot summarization returns no response headers until the whole summary
    // exists, which anything watching time-to-headers reads as a dead connection.
    // Compaction became unreachable that way, so the call must stream.
    const summaryModel = model();
    state.model = summaryModel;
    await drain(
      createSummarizationStream(
        [{ role: "user", content: "history" }],
        { prompt: "continue", model: MODEL, silent: true },
        summaryModel,
      ),
    );
    expect(summaryModel.doGenerateCalls).toHaveLength(0);
    expect(JSON.stringify(summaryModel.doStreamCalls[0]?.prompt)).toContain(
      "Compact this conversation",
    );
  });

  it("rejects a summary whose stream errored but still resolved partial text", async () => {
    // An error part resolves `.text` with partial output rather than rejecting.
    const partialFailure = new Error("provider dropped the summary mid-stream");
    const healthy = model();
    state.model = new MockLanguageModelV3({
      modelId: MODEL,
      // Only the summary errors, so refusing it is the sole thing that can reject.
      doStream: async (options) =>
        isSummaryCall(options)
          ? {
              stream: simulateReadableStream({
                chunks: [
                  { type: "text-start", id: "s" },
                  { type: "text-delta", id: "s", delta: "A partial sum" },
                  { type: "error", error: partialFailure },
                  {
                    type: "finish",
                    finishReason: { unified: "error", raw: "error" },
                    usage,
                  },
                ] as never,
              }),
            }
          : healthy.doStream(options),
    });
    const stream = createSummarizationStream(
      [{ role: "user", content: "history" }],
      { prompt: "continue", model: MODEL, silent: true },
      state.model,
    );
    await expect(drain(stream)).rejects.toBe(partialFailure);
  });

  it("rejects a summary truncated at the output cap", async () => {
    // finishReason "length" delivers partial text without an error part.
    const healthy = model();
    state.model = new MockLanguageModelV3({
      modelId: MODEL,
      // Only the summary truncates, so refusing it is the sole thing that can reject.
      doStream: async (options) =>
        isSummaryCall(options)
          ? {
              stream: simulateReadableStream({
                chunks: [
                  { type: "text-start", id: "s" },
                  { type: "text-delta", id: "s", delta: "A partial sum" },
                  { type: "text-end", id: "s" },
                  {
                    type: "finish",
                    finishReason: { unified: "length", raw: "max_tokens" },
                    usage,
                  },
                ] as never,
              }),
            }
          : healthy.doStream(options),
    });
    const stream = createSummarizationStream(
      [{ role: "user", content: "history" }],
      { prompt: "continue", model: MODEL, silent: true },
      state.model,
    );
    await expect(drain(stream)).rejects.toThrow(CompactionRejectedError);
  });

  it("rejects a summary whose stream disconnected before the finish chunk", async () => {
    // With output but no finish chunk, ai resolves the partial text, fires no
    // error, and defaults finishReason to "other".
    const healthy = model();
    state.model = new MockLanguageModelV3({
      modelId: MODEL,
      doStream: async (options) =>
        isSummaryCall(options)
          ? {
              stream: simulateReadableStream({
                chunks: [
                  { type: "text-start", id: "s" },
                  { type: "text-delta", id: "s", delta: "A partial sum" },
                ] as never,
              }),
            }
          : healthy.doStream(options),
    });
    const stream = createSummarizationStream(
      [{ role: "user", content: "history" }],
      { prompt: "continue", model: MODEL, silent: true },
      state.model,
    );
    await expect(drain(stream)).rejects.toThrow(CompactionRejectedError);
  });

  it.each([
    { terminal: undefined, reason: undefined, expected: "other" },
    {
      terminal: "response.incomplete",
      reason: "content_filter",
      expected: "content-filter",
    },
    {
      terminal: "response.incomplete",
      reason: "max_output_tokens",
      expected: "length",
    },
    { terminal: "response.completed", reason: undefined, expected: "stop" },
  ])("handles a Responses summary finishing with $expected", async ({
    terminal,
    reason,
    expected,
  }) => {
    const healthy = model();
    state.model = new MockLanguageModelV3({
      modelId: "openai.gpt-5.5",
      doStream: async (options) => {
        if (!isSummaryCall(options)) return healthy.doStream(options);
        const events = [
          { type: "response.output_text.delta", delta: "A compact summary" },
          ...(terminal
            ? [
                {
                  type: terminal,
                  response: {
                    status:
                      terminal === "response.completed"
                        ? "completed"
                        : "incomplete",
                    ...(reason ? { incomplete_details: { reason } } : {}),
                  },
                },
              ]
            : []),
        ];
        const sse = new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(
              new TextEncoder().encode(
                events
                  .map(
                    (event) =>
                      `event: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`,
                  )
                  .join(""),
              ),
            );
            controller.close();
          },
        });
        return { stream: parseResponsesSSE(sse, { idleTimeoutMs: 5_000 }) };
      },
    });
    const stream = createSummarizationStream(
      [{ role: "user", content: "history" }],
      { prompt: "continue", model: "pensar:openai.gpt-5.5", silent: true },
      state.model,
    );
    if (expected === "stop") {
      await expect(drain(stream)).resolves.toBeUndefined();
    } else {
      await expect(drain(stream)).rejects.toThrow(`finishReason: ${expected}`);
    }
  });

  it("records summary cancellation without hiding the original error", async () => {
    const cancelled = new Error("cancelled");
    cancelled.name = "AbortError";
    state.model = new MockLanguageModelV3({
      doStream: async () => {
        throw cancelled;
      },
    });
    const stream = createSummarizationStream(
      [{ role: "user", content: "history" }],
      {
        prompt: "continue",
        model: MODEL,
        silent: true,
      },
      state.model,
    );
    await expect(drain(stream)).rejects.toBe(cancelled);
    expect(
      otel
        .getFinishedSpans()
        .find((span) => span.name === "apex.context.compact")?.attributes[
        "apex.compaction.outcome"
      ],
    ).toBe("aborted");
  });

  it("records proactive escalation, summary failure and the minimal reset", async () => {
    const normal = model();
    state.model = new MockLanguageModelV3({
      modelId: MODEL,
      doStream: (options) =>
        isSummaryCall(options)
          ? Promise.reject(new Error("context length exceeded"))
          : normal.doStream(options),
    });
    await runWithAiPayloadCapture(true, () =>
      drain(
        streamResponse({
          prompt: "original task",
          model: MODEL,
          silent: true,
          sessionId: "ses_fallback",
          messages: [{ role: "user", content: "irreducible ".repeat(100_000) }],
        }),
      ),
    );
    const spans = otel.getFinishedSpans();
    const compact = spans.filter(
      (span) => span.name === "apex.context.compact",
    );
    expect(compact[0]?.attributes["apex.compaction.trigger"]).toBe("proactive");
    expect(
      compact.some(
        (span) => span.attributes["apex.compaction.outcome"] === "failed",
      ),
    ).toBe(true);
    const reset = compact.find(
      (span) => span.attributes["apex.compaction.method"] === "reset",
    );
    expect(reset?.attributes["apex.compaction.trigger"]).toBe(
      "summary_overflow",
    );
    expect(reset?.attributes["apex.compaction.previous_span_id"]).toBeTruthy();
    expect(
      compact.find(
        (span) => span.attributes["apex.compaction.outcome"] === "failed",
      )?.attributes["apex.compaction.evidence.after.status"],
    ).toBe("unavailable");
    expect(
      JSON.parse(
        String(reset?.attributes["apex.compaction.evidence.after.json"]),
      )?.messages,
    ).toEqual([{ role: "user", content: "original task" }]);
    // A resumed agent turn must carry the reset's span id. Summarizer attempts are
    // `ai.streamText` spans too now, so they are excluded rather than assumed last.
    expect(
      spans
        .filter(
          (span) =>
            span.name === "ai.streamText" &&
            span.attributes["ai.telemetry.functionId"] !== SUMMARIZE_FN,
        )
        .map(
          (span) => span.attributes["ai.telemetry.metadata.compactionSpanId"],
        ),
    ).toContain(reset?.spanContext().spanId);
  });

  it("delegates steps and totalUsage from createSummarizationStream to the resumed stream", async () => {
    state.model = model();
    const stream = createSummarizationStream(
      [{ role: "user", content: "history" }],
      {
        prompt: "continue",
        model: MODEL,
        silent: true,
      },
      state.model,
    );

    await drain(stream);

    const steps = await stream.steps;
    const totalUsage = await stream.totalUsage;
    expect(Array.isArray(steps)).toBe(true);
    expect(steps.length).toBeGreaterThan(0);
    expect(totalUsage).toBeDefined();
    expect(typeof totalUsage.totalTokens).toBe("number");
  });
});
