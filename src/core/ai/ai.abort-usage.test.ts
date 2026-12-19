import type { LanguageModelV3StreamPart } from "@ai-sdk/provider";
import { MockLanguageModelV3 } from "ai/test";
import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import type { UsageRecorder } from "./ai";

const state: { model?: MockLanguageModelV3 } = {};
vi.mock("./utils", async () => ({
  ...(await vi.importActual<typeof import("./utils")>("./utils")),
  getProviderModel: () => state.model,
}));
const { streamResponse, runWithStepContext } = await import("./ai");

const usage = {
  inputTokens: { total: 120, noCache: 10, cacheRead: 100, cacheWrite: 10 },
  outputTokens: { total: 12, text: 12, reasoning: undefined },
};

function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((done) => {
    resolve = done;
  });
  return { promise, resolve };
}

describe("completed provider usage during a held tool", () => {
  it.each([
    "abort",
    "complete",
  ] as const)("records the completed call once on %s", async (outcome) => {
    const entered = deferred();
    const release = deferred();
    const abort = new AbortController();
    const record = vi.fn<UsageRecorder>(async () => {});
    const provider = vi.fn(async () => ({
      stream: new ReadableStream<LanguageModelV3StreamPart>({
        start(controller) {
          controller.enqueue({ type: "stream-start", warnings: [] });
          controller.enqueue({
            type: "tool-call",
            toolCallId: "call-held",
            toolName: "hold",
            input: "{}",
          });
          controller.enqueue({
            type: "finish",
            finishReason: { unified: "tool-calls", raw: "tool_use" },
            usage,
          });
          controller.close();
        },
      }),
    }));
    state.model = new MockLanguageModelV3({ doStream: provider });
    await runWithStepContext(
      { sessionId: "session-usage", seedStepSeq: 4 },
      async () => {
        const stream = await streamResponse({
          model: "claude-haiku-4-5",
          system: "Synthetic accounting test.",
          prompt: "Wait for the test barrier.",
          abortSignal: abort.signal,
          usageRecorder: record,
          tools: {
            hold: {
              inputSchema: z.object({}),
              execute: async () => {
                entered.resolve();
                await release.promise;
                return "released";
              },
            },
          },
          silent: true,
        });
        const consumed = (async () => {
          for await (const _part of stream.fullStream) {
          }
        })();
        await entered.promise;
        if (outcome === "abort")
          abort.abort(new DOMException("Stopped by test", "AbortError"));
        release.resolve();
        await consumed;
      },
    );
    expect(provider).toHaveBeenCalledOnce();
    expect(record).toHaveBeenCalledExactlyOnceWith(
      "claude-haiku-4-5",
      120,
      12,
      {
        sessionId: "session-usage",
        stepSeq: 4,
        cacheReadTokens: 100,
        cacheWriteTokens: 10,
      },
    );
  });
});

it.each([
  "plain",
  "transport",
] as const)("refuses tool execution when usage persistence fails (%s)", async (kind) => {
  const failure = Object.assign(
    new Error("Usage persistence rejected"),
    kind === "transport" ? { code: "ECONNRESET" } : {},
  );
  const execute = vi.fn(async () => "unexpected");
  const record = vi.fn(async () => {
    throw failure;
  });
  const provider = vi.fn(async () => ({
    stream: new ReadableStream<LanguageModelV3StreamPart>({
      start(controller) {
        controller.enqueue({
          type: "tool-call",
          toolCallId: "call-fenced",
          toolName: "hold",
          input: "{}",
        });
        controller.enqueue({
          type: "finish",
          finishReason: { unified: "tool-calls", raw: "tool_use" },
          usage,
        });
        controller.close();
      },
    }),
  }));
  state.model = new MockLanguageModelV3({ doStream: provider });
  const consume = runWithStepContext(
    { sessionId: "session-usage" },
    async () => {
      const stream = streamResponse({
        model: "claude-haiku-4-5",
        prompt: "Synthetic persistence failure.",
        usageRecorder: record,
        tools: { hold: { inputSchema: z.object({}), execute } },
        silent: true,
      });
      for await (const _part of stream.fullStream) {
      }
    },
  );
  await expect(consume).rejects.toBe(failure);
  expect(provider).toHaveBeenCalledOnce();
  expect(record).toHaveBeenCalledOnce();
  expect(execute).not.toHaveBeenCalled();
});

it("awaits the primary receipt before starting any tool", async () => {
  const recording = deferred();
  const saved = deferred();
  const execute = vi.fn(async () => "done");
  const record = vi.fn(async () => {
    recording.resolve();
    await saved.promise;
  });
  state.model = new MockLanguageModelV3({
    doStream: async () => ({
      stream: new ReadableStream<LanguageModelV3StreamPart>({
        start(controller) {
          controller.enqueue({
            type: "tool-call",
            toolCallId: "call-fenced",
            toolName: "hold",
            input: "{}",
          });
          controller.enqueue({
            type: "finish",
            finishReason: { unified: "tool-calls", raw: "tool_use" },
            usage,
          });
          controller.close();
        },
      }),
    }),
  });
  const consume = runWithStepContext(
    { sessionId: "session-usage" },
    async () => {
      const stream = streamResponse({
        model: "claude-haiku-4-5",
        prompt: "Synthetic persistence barrier.",
        usageRecorder: record,
        tools: { hold: { inputSchema: z.object({}), execute } },
        silent: true,
      });
      for await (const _part of stream.fullStream) {
      }
    },
  );
  await recording.promise;
  expect(execute).not.toHaveBeenCalled();
  saved.resolve();
  await consume;
  expect(execute).toHaveBeenCalledOnce();
});

it.each([
  "valid",
  "invalid",
  "refused",
  "provider-error",
  "zero-primary",
  "record-error",
] as const)("accounts for completed repair independently of tool result (%s)", async (outcome) => {
  const persistenceFailure = Object.assign(
    new Error("Repair usage write rejected"),
    { code: "ECONNRESET" },
  );
  const record = vi.fn<UsageRecorder>(
    async (_model, _input, _output, context) => {
      if (outcome === "record-error" && context?.usageKey)
        throw persistenceFailure;
    },
  );
  const execute = vi.fn(async () => "done");
  const repairUsage = {
    inputTokens: { total: 15, noCache: 5, cacheRead: 8, cacheWrite: 2 },
    outputTokens: { total: 3, text: 3, reasoning: undefined },
  };
  const generate = vi.fn(async () => {
    if (outcome === "provider-error")
      throw new Error("Synthetic provider refusal before response");
    return {
      content: [
        {
          type: "text" as const,
          text:
            outcome === "refused"
              ? "Cannot provide JSON"
              : JSON.stringify({
                  count: outcome === "invalid" ? "still invalid" : 2,
                }),
        },
      ],
      finishReason: { unified: "stop" as const, raw: "stop" },
      usage: repairUsage,
      warnings: [],
    };
  });
  state.model = new MockLanguageModelV3({
    doGenerate: generate,
    doStream: async () => ({
      stream: new ReadableStream<LanguageModelV3StreamPart>({
        start(controller) {
          controller.enqueue({
            type: "tool-call",
            toolCallId: "call-repair",
            toolName: "count",
            input: '{"count":"invalid"}',
          });
          controller.enqueue({
            type: "finish",
            finishReason: { unified: "tool-calls", raw: "tool_use" },
            usage:
              outcome === "zero-primary"
                ? {
                    inputTokens: {
                      total: 0,
                      noCache: 0,
                      cacheRead: 0,
                      cacheWrite: 0,
                    },
                    outputTokens: { total: 0, text: 0, reasoning: undefined },
                  }
                : usage,
          });
          controller.close();
        },
      }),
    }),
  });
  const consumed = runWithStepContext(
    { sessionId: "session-usage", seedStepSeq: 7 },
    async () => {
      const stream = streamResponse({
        model: "claude-haiku-4-5",
        prompt: "Synthetic input validation.",
        usageRecorder: record,
        tools: {
          count: { inputSchema: z.object({ count: z.number() }), execute },
        },
        silent: true,
      });
      for await (const _part of stream.fullStream) {
      }
    },
  );
  if (outcome === "record-error")
    await expect(consumed).rejects.toBe(persistenceFailure);
  else await consumed;
  expect(generate).toHaveBeenCalledOnce();
  expect(record).toHaveBeenCalledTimes(outcome === "provider-error" ? 1 : 2);
  expect(record.mock.calls[0]).toEqual([
    "claude-haiku-4-5",
    outcome === "zero-primary" ? 0 : 120,
    outcome === "zero-primary" ? 0 : 12,
    expect.objectContaining({ sessionId: "session-usage", stepSeq: 7 }),
  ]);
  if (outcome !== "provider-error")
    expect(record.mock.calls[1]).toEqual([
      "claude-haiku-4-5",
      15,
      3,
      {
        sessionId: "session-usage",
        stepSeq: 7,
        usageKind: "repair",
        usageKey: "repair:call-repair",
        cacheReadTokens: 8,
        cacheWriteTokens: 2,
      },
    ]);
  expect(execute).toHaveBeenCalledTimes(
    outcome === "valid" || outcome === "zero-primary" ? 1 : 0,
  );
});

it.each([
  "single",
  "twice",
  "persist-error",
  "context-error",
] as const)("records auxiliary summaries without advancing primary identity (%s)", async (mode) => {
  const persistenceFailure = Object.assign(
    new Error(
      mode === "context-error"
        ? "token limit persistence failure"
        : "Summary usage write rejected",
    ),
    { code: "ECONNRESET" },
  );
  const record = vi.fn<UsageRecorder>(
    async (_model, _input, _output, context) => {
      if (
        (mode === "persist-error" || mode === "context-error") &&
        context?.usageKind === "summary"
      )
        throw persistenceFailure;
    },
  );
  let summaries = 0;
  const summarized = vi.fn();
  const provider = vi.fn(
    async (options: Parameters<MockLanguageModelV3["doStream"]>[0]) => {
      const isSummary = JSON.stringify(options.prompt).includes(
        "Compact this conversation",
      );
      if (isSummary) summaries++;
      return {
        stream: new ReadableStream<LanguageModelV3StreamPart>({
          start(controller) {
            controller.enqueue({ type: "text-start", id: "text" });
            controller.enqueue({
              type: "text-delta",
              id: "text",
              delta: isSummary ? "Short historical summary." : "Finished.",
            });
            controller.enqueue({ type: "text-end", id: "text" });
            if (isSummary && mode === "twice" && summaries === 1)
              controller.enqueue({
                type: "tool-call",
                toolName: "lookup",
                toolCallId: "summary-unexecuted",
                input: "{}",
              });
            controller.enqueue({
              type: "finish",
              finishReason: { unified: "stop", raw: "stop" },
              usage,
            });
            controller.close();
          },
        }),
      };
    },
  );
  state.model = new MockLanguageModelV3({ doStream: provider });
  const consumed = runWithStepContext(
    { sessionId: "session-usage", seedStepSeq: 2 },
    async () => {
      const stream = streamResponse({
        model: "custom:fixture:small",
        prompt: "Continue the summary.",
        tools: {
          lookup: {
            inputSchema: z.object({}),
            execute: async () => {
              throw new Error("Summary must not execute tools");
            },
          },
        },
        authConfig: {
          customProviders: {
            fixture: {
              baseUrl: "https://example.invalid/v1",
              models: [
                { id: "small", contextLength: 65536, maxOutputTokens: 32768 },
              ],
            },
          },
        },
        messages: [
          { role: "user", content: "Prior task." },
          { role: "assistant", content: "Historical text. ".repeat(12000) },
          { role: "user", content: "Continue." },
        ],
        usageRecorder: record,
        onSummarized: summarized,
        silent: true,
      });
      for await (const _part of stream.fullStream) {
      }
    },
  );
  if (mode === "persist-error" || mode === "context-error") {
    await expect(consumed).rejects.toBe(persistenceFailure);
    expect(provider).toHaveBeenCalledOnce();
    expect(record).toHaveBeenCalledOnce();
    expect(summarized).not.toHaveBeenCalled();
    return;
  }
  await consumed;
  const expectedSummaries = mode === "twice" ? 2 : 1;
  expect(summarized).toHaveBeenCalledOnce();
  expect(provider).toHaveBeenCalledTimes(expectedSummaries + 1);
  expect(record).toHaveBeenCalledTimes(expectedSummaries + 1);
  const contexts = record.mock.calls.map((call) => call[3]);
  for (const context of contexts.slice(0, expectedSummaries))
    expect(context).toEqual({
      sessionId: "session-usage",
      stepSeq: 2,
      usageKind: "summary",
      usageKey: expect.stringMatching(/^summary:[a-f0-9]{64}$/),
      cacheReadTokens: 100,
      cacheWriteTokens: 10,
    });
  expect(
    new Set(
      contexts.slice(0, expectedSummaries).map((context) => context?.usageKey),
    ).size,
  ).toBe(expectedSummaries);
  expect(contexts.at(-1)).toEqual({
    sessionId: "session-usage",
    stepSeq: 2,
    cacheReadTokens: 100,
    cacheWriteTokens: 10,
  });
});
