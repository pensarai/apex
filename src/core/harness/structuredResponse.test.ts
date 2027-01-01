import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { LanguageModelV3StreamPart } from "@ai-sdk/provider";
import {
  hasToolCall,
  simulateReadableStream,
  stepCountIs,
  streamText,
} from "ai";
import { MockLanguageModelV3 } from "ai/test";
import { afterEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";
import type { streamResponse } from "../ai";
import { setLogSink } from "../logger/structured";
import type { SessionInfo } from "../session";
import {
  createReportErrorTool,
  PentestReportedError,
  REPORT_ERROR_TOOL_NAME,
  type ReportedError,
} from "../tools/reportError";
import type { ResponseValidator } from "../tools/response";
import { OffensiveSecurityAgent } from "./offensiveSecurityAgent";

const observed = vi.hoisted(() => ({
  model: undefined as MockLanguageModelV3 | undefined,
  useRecovery: false,
}));
vi.mock("../ai", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../ai")>();
  return {
    ...actual,
    streamResponse: (request: Parameters<typeof streamResponse>[0]) => {
      const model = observed.model;
      if (!model) throw new Error("Missing fixture model");
      if (observed.useRecovery)
        return actual.streamResponse({
          ...request,
          model: "claude-haiku-4-5",
          languageModelMiddleware: {
            specificationVersion: "v3",
            wrapStream: ({ params }) => model.doStream(params),
          },
        });
      return streamText({
        model,
        tools: request.tools,
        activeTools: request.activeTools,
        stopWhen: request.stopWhen,
        prompt: "Submit the fixture result",
      });
    },
  };
});

const roots: string[] = [];
afterEach(() => {
  for (const root of roots.splice(0))
    rmSync(root, { recursive: true, force: true });
  observed.model = undefined;
  observed.useRecovery = false;
  setLogSink(null);
  vi.unstubAllEnvs();
});

function fixture(
  turns: Array<
    { result: unknown } | "finish" | "finish-other" | "finish-truncated"
  >,
  validateResponse?: ResponseValidator,
  recoverIncompleteResponse = false,
  stopWhen?: Parameters<typeof streamText>[0]["stopWhen"],
  offerReportError = false,
  onReportError: (error: ReportedError) => void = () => {},
) {
  let calls = 0;
  const model = new MockLanguageModelV3({
    doStream: async () => {
      const turn = turns[calls++];
      if (!turn) throw new Error("Unexpected fixture model turn");
      return {
        stream: simulateReadableStream<LanguageModelV3StreamPart>({
          chunks: [
            { type: "stream-start", warnings: [] },
            ...(turn === "finish" ||
            turn === "finish-other" ||
            turn === "finish-truncated"
              ? []
              : [
                  {
                    type: "tool-call" as const,
                    toolCallId: `response-${calls}`,
                    toolName: "response",
                    input: JSON.stringify(turn),
                  },
                ]),
            {
              type: "finish",
              finishReason: {
                unified:
                  turn === "finish"
                    ? "stop"
                    : turn === "finish-other" || turn === "finish-truncated"
                      ? "other"
                      : "tool-calls",
                raw:
                  turn === "finish"
                    ? "stop"
                    : turn === "finish-other"
                      ? "unknown"
                      : turn === "finish-truncated"
                        ? undefined
                        : "tool_calls",
              },
              usage: {
                inputTokens: {
                  total: 1,
                  noCache: 1,
                  cacheRead: 0,
                  cacheWrite: 0,
                },
                outputTokens: { total: 1, text: 1, reasoning: 0 },
              },
            },
          ],
        }),
      };
    },
  });
  observed.model = model;
  const root = mkdtempSync(join(tmpdir(), "structured-response-"));
  roots.push(root);
  const agent = new OffensiveSecurityAgent<{ done: boolean }>({
    session: {
      id: "ses_structured_response",
      version: "1.0.0",
      rootPath: root,
      targets: [],
      time: { created: 1, updated: 1 },
      logsPath: join(root, "logs"),
      findingsPath: join(root, "findings"),
      scratchpadPath: join(root, "scratchpad"),
      pocsPath: join(root, "pocs"),
    } satisfies SessionInfo,
    model: "fixture-model",
    prompt: "Submit the fixture result",
    toolProtocol: "direct",
    activeTools: offerReportError
      ? ["response", REPORT_ERROR_TOOL_NAME]
      : ["response"],
    ...(offerReportError
      ? {
          extraTools: {
            [REPORT_ERROR_TOOL_NAME]: createReportErrorTool(onReportError),
          },
        }
      : {}),
    responseSchema: z.object({ done: z.boolean() }),
    validateResponse,
    recoverIncompleteResponse,
    stopWhen,
  });
  return { agent, calls: () => calls, model };
}

describe("structured response through the SDK loop", () => {
  it.each([
    ["missing_response", "finish", false, undefined, 0],
    ["schema_rejection", { result: {} }, false, "schema_rejection", 0],
    [
      "validation_rejection",
      { result: { done: true } },
      false,
      "validation_rejection",
      0,
    ],
    ["exhausted_correction", "finish", true, undefined, 2],
  ] as const)("logs %s for an unvalidated ending without changing the failure", async (reason, first, recover, lastRejection, correctionsAttempted) => {
    vi.stubEnv("PENSAR_LOG_FORMAT", "json");
    const logs: string[] = [];
    setLogSink((line) => logs.push(line));
    observed.useRecovery = recover;
    const f = fixture(
      recover ? [first, "finish", "finish"] : [first, "finish"],
      () => "Rejected fixture",
      recover,
    );

    await expect(f.agent.consume()).rejects.toThrow(
      "Structured agent ended without a validated response",
    );
    const events = logs
      .filter((line) => line.includes("Structured response incomplete"))
      .map((line) => JSON.parse(line));
    expect(events).toEqual([
      expect.objectContaining({
        reason,
        ...(lastRejection ? { lastRejection } : {}),
        correctionsAttempted,
      }),
    ]);
  });

  it("corrects a prose-only ending in the same conversation", async () => {
    const f = fixture(["finish", { result: { done: true } }], undefined, true);
    observed.useRecovery = true;
    await expect(f.agent.consume()).resolves.toEqual({ done: true });
    await f.agent.drained;
    expect(f.calls()).toBe(2);
    expect(f.model.doStreamCalls[1]?.prompt).toContainEqual(
      expect.objectContaining({
        role: "user",
        content: [
          expect.objectContaining({
            type: "text",
            text: expect.stringContaining(
              "without an accepted response tool result",
            ),
          }),
        ],
        providerOptions: expect.objectContaining({
          apex: { origin: "harness" },
        }),
      }),
    );
  });

  it("corrects an ending with an unrecognized provider finish reason", async () => {
    const f = fixture(
      ["finish-other", { result: { done: true } }],
      undefined,
      true,
    );
    observed.useRecovery = true;
    await expect(f.agent.consume()).resolves.toEqual({ done: true });
    await f.agent.drained;
    expect(f.calls()).toBe(2);
  });

  it("resumes provider streams cut off before their stop reason without spending corrections", async () => {
    const f = fixture(
      [
        "finish-truncated",
        "finish-truncated",
        "finish-truncated",
        { result: { done: true } },
      ],
      undefined,
      true,
    );
    observed.useRecovery = true;
    await expect(f.agent.consume()).resolves.toEqual({ done: true });
    await f.agent.drained;
    expect(f.calls()).toBe(4);
  });

  it("does not reset the cut-off resume budget across structured corrections", async () => {
    const f = fixture(
      Array.from({ length: 20 }, () => "finish-truncated"),
      undefined,
      true,
    );
    observed.useRecovery = true;
    await expect(f.agent.consume()).rejects.toThrow(
      "Structured agent ended without a validated response",
    );
    await f.agent.drained;
    // 1 initial + 3 cut-off resumes + 2 structured corrections (no fresh resumes)
    expect(f.calls()).toBe(6);
  });

  it("bounds unsuccessful corrections and still fails loudly", async () => {
    const f = fixture(["finish", "finish", "finish"], undefined, true);
    observed.useRecovery = true;
    await expect(f.agent.consume()).rejects.toThrow(
      "Structured agent ended without a validated response",
    );
    await f.agent.drained;
    expect(f.calls()).toBe(3);
  });

  it("does not extend an explicit step limit", async () => {
    const f = fixture(["finish"], undefined, true, stepCountIs(1));
    observed.useRecovery = true;
    await expect(f.agent.consume()).rejects.toThrow(
      "Structured agent ended without a validated response",
    );
    await f.agent.drained;
    expect(f.calls()).toBe(1);
  });

  function recordFinalStepTools(finalCall: "response" | "report_error") {
    const offered: string[][] = [];
    observed.model = new MockLanguageModelV3({
      doStream: async ({ tools }) => {
        const names = (tools ?? []).map((tool) => tool.name).sort();
        offered.push(names);
        const last = offered.length === 2;
        const call =
          last && finalCall === "report_error"
            ? {
                toolName: REPORT_ERROR_TOOL_NAME,
                input: JSON.stringify({
                  reason: "target_unreachable",
                  message: "The replacement target refused every connection",
                }),
              }
            : {
                toolName: "response",
                input: JSON.stringify({
                  result: { done: last ? true : "not yet" },
                }),
              };
        return {
          stream: simulateReadableStream<LanguageModelV3StreamPart>({
            chunks: [
              { type: "stream-start", warnings: [] },
              {
                type: "tool-call",
                toolCallId: `call-${offered.length}`,
                ...call,
              },
              {
                type: "finish",
                finishReason: { unified: "tool-calls", raw: "tool_calls" },
                usage: {
                  inputTokens: {
                    total: 1,
                    noCache: 1,
                    cacheRead: 0,
                    cacheWrite: 0,
                  },
                  outputTokens: { total: 1, text: 1, reasoning: 0 },
                },
              },
            ],
          }),
        };
      },
    });
    return offered;
  }

  it("offers only the response tool on the last step when report_error is not configured", async () => {
    const f = fixture([], undefined, false, stepCountIs(2));
    const offered = recordFinalStepTools("response");
    observed.useRecovery = true;
    await expect(f.agent.consume()).resolves.toEqual({ done: true });
    await f.agent.drained;
    expect(offered).toHaveLength(2);
    expect(offered[1]).toEqual(["response"]);
  });

  it("keeps report_error beside the response tool on the last step an explicit step limit allows", async () => {
    const f = fixture([], undefined, false, stepCountIs(2), true);
    const offered = recordFinalStepTools("response");
    observed.useRecovery = true;
    await expect(f.agent.consume()).resolves.toEqual({ done: true });
    await f.agent.drained;
    expect(offered).toHaveLength(2);
    expect(offered[1]).toEqual([REPORT_ERROR_TOOL_NAME, "response"].sort());
  });

  it("lets the last step report a blocker through report_error", async () => {
    const reported: ReportedError[] = [];
    const f = fixture(
      [],
      undefined,
      false,
      [stepCountIs(2), hasToolCall(REPORT_ERROR_TOOL_NAME)],
      true,
      (error) => reported.push(error),
    );
    const offered = recordFinalStepTools("report_error");
    observed.useRecovery = true;
    await expect(f.agent.consume()).resolves.toBeUndefined();
    await f.agent.drained;
    expect(offered[1]).toEqual([REPORT_ERROR_TOOL_NAME, "response"].sort());
    expect(reported).toEqual([
      {
        reason: "target_unreachable",
        message: "The replacement target refused every connection",
      },
    ]);
  });

  it("recovers an unfinished response after output truncation with retained context", async () => {
    const f = fixture([], undefined, true);
    observed.useRecovery = true;
    const doStream = vi.fn().mockImplementation(async ({ prompt }) => ({
      stream: simulateReadableStream<LanguageModelV3StreamPart>({
        chunks:
          doStream.mock.calls.length === 1
            ? [
                {
                  type: "tool-input-start",
                  id: "partial",
                  toolName: "response",
                },
                {
                  type: "tool-input-delta",
                  id: "partial",
                  delta: '{"result":',
                },
                {
                  type: "finish",
                  finishReason: { unified: "length", raw: "max_tokens" },
                  usage: {
                    inputTokens: {
                      total: 1,
                      noCache: 1,
                      cacheRead: 0,
                      cacheWrite: 0,
                    },
                    outputTokens: { total: 1, text: 1, reasoning: 0 },
                  },
                },
              ]
            : [
                {
                  type: "tool-call",
                  toolCallId: "corrected",
                  toolName: "response",
                  input: JSON.stringify({ result: { done: true } }),
                },
                {
                  type: "finish",
                  finishReason: { unified: "tool-calls", raw: "tool_use" },
                  usage: {
                    inputTokens: {
                      total: 1,
                      noCache: 1,
                      cacheRead: 0,
                      cacheWrite: 0,
                    },
                    outputTokens: { total: 1, text: 1, reasoning: 0 },
                  },
                },
              ],
      }),
      request: { body: JSON.stringify(prompt) },
    }));
    observed.model = new MockLanguageModelV3({ doStream });
    await expect(f.agent.consume()).resolves.toEqual({ done: true });
    await f.agent.drained;
    expect(doStream).toHaveBeenCalledTimes(2);
    const correctionPrompt = JSON.stringify(doStream.mock.calls[1][0].prompt);
    expect(correctionPrompt).toContain("Submit the fixture result");
    expect(correctionPrompt).toContain("do not restart the investigation");
  });

  it("keeps semantic validation active during final-response correction", async () => {
    const f = fixture(
      [{ result: { done: false } }, "finish", { result: { done: true } }],
      (value) =>
        (value as { done: boolean }).done ? undefined : "Finish the coverage",
      true,
    );
    observed.useRecovery = true;
    await expect(f.agent.consume()).resolves.toEqual({ done: true });
    await f.agent.drained;
    expect(f.calls()).toBe(3);
  });
  it("awaits an asynchronous validator before refusing or accepting the response", async () => {
    const checked: unknown[] = [];
    const f = fixture(
      [{ result: { done: false } }, { result: { done: true } }],
      async (value) => {
        await new Promise((resolve) => setTimeout(resolve, 1));
        checked.push(value);
        return (value as { done: boolean }).done
          ? undefined
          : "Rewrite the artifact in place";
      },
    );
    await expect(f.agent.consume()).resolves.toEqual({ done: true });
    await f.agent.drained;
    expect(f.calls()).toBe(2);
    expect(checked).toEqual([{ done: false }, { done: true }]);
  });

  it("reports an asynchronous refusal when the run ends before a correction", async () => {
    const f = fixture([{ result: { done: true } }, "finish"], async () =>
      Promise.resolve("Rewrite the artifact in place"),
    );
    const failure = await f.agent.consume().catch((error: unknown) => error);
    await f.agent.drained;
    expect(failure).toMatchObject({
      message: "Structured agent ended without a validated response",
      cause: { message: "Rewrite the artifact in place" },
    });
  });

  it("continues after invalid response arguments and stops after valid capture", async () => {
    const f = fixture([{ result: {} }, { result: { done: true } }]);
    await expect(f.agent.consume()).resolves.toEqual({ done: true });
    await f.agent.drained;
    expect(f.calls()).toBe(2);
  });

  it("reports a newer schema failure instead of stale semantic feedback", async () => {
    const f = fixture(
      [{ result: { done: true } }, { result: {} }, "finish"],
      () => "Earlier impact feedback",
    );
    const failure = await f.agent.consume().catch((error: unknown) => error);
    await f.agent.drained;
    expect(failure).toMatchObject({
      cause: expect.stringContaining("Invalid input for tool response"),
    });
  });

  it("reports the latest semantic rejection after an earlier schema failure", async () => {
    const f = fixture(
      [{ result: {} }, { result: { done: true } }, "finish"],
      () => "Assess downstream impact using the investigation",
    );
    const failure = await f.agent.consume().catch((error: unknown) => error);
    await f.agent.drained;
    expect(failure).toMatchObject({
      cause: { message: "Assess downstream impact using the investigation" },
    });
  });

  it("preserves semantic feedback when the run ends before a correction", async () => {
    const f = fixture(
      [{ result: { done: true } }, "finish"],
      () => "Assess downstream impact using the investigation",
    );
    const failure = await f.agent.consume().catch((error: unknown) => error);
    await f.agent.drained;
    expect(failure).toMatchObject({
      message: "Structured agent ended without a validated response",
      cause: { message: "Assess downstream impact using the investigation" },
    });
  });

  it("rejects a finished run without validated output and preserves the tool error", async () => {
    const f = fixture([{ result: {} }, "finish"]);
    const failure = await f.agent.consume().catch((error: unknown) => error);
    await f.agent.drained;
    expect(failure).toBeInstanceOf(Error);
    expect(failure).toMatchObject({
      message: "Structured agent ended without a validated response",
      sessionId: "ses_structured_response",
      cause: expect.stringContaining("Invalid input for tool response"),
    });
    expect(f.calls()).toBe(2);
  });
});

function reportErrorAgent(options: {
  input: unknown;
  onError?: (error: ReportedError) => void;
  resolveResult?: () => { done: boolean };
}) {
  let calls = 0;
  const model = new MockLanguageModelV3({
    doStream: async () => {
      calls++;
      if (calls > 1) throw new Error("report_error did not stop the run");
      return {
        stream: simulateReadableStream({
          chunks: [
            { type: "stream-start", warnings: [] },
            {
              type: "tool-call" as const,
              toolCallId: "report-error-1",
              toolName: REPORT_ERROR_TOOL_NAME,
              input: JSON.stringify(options.input),
            },
            {
              type: "finish",
              finishReason: { unified: "tool-calls", raw: "tool_calls" },
              usage: {
                inputTokens: {
                  total: 1,
                  noCache: 1,
                  cacheRead: 0,
                  cacheWrite: 0,
                },
                outputTokens: { total: 1, text: 1, reasoning: 0 },
              },
            },
          ],
        }),
      };
    },
  });
  observed.model = model;
  const root = mkdtempSync(join(tmpdir(), "structured-report-error-"));
  roots.push(root);
  const agent = new OffensiveSecurityAgent<{ done: boolean }>({
    session: {
      id: "ses_structured_report_error",
      version: "1.0.0",
      rootPath: root,
      targets: [],
      time: { created: 1, updated: 1 },
      logsPath: join(root, "logs"),
      findingsPath: join(root, "findings"),
      scratchpadPath: join(root, "scratchpad"),
      pocsPath: join(root, "pocs"),
    } satisfies SessionInfo,
    model: "fixture-model",
    prompt: "Report the blocker",
    toolProtocol: "direct",
    activeTools: ["response", REPORT_ERROR_TOOL_NAME],
    responseSchema: z.object({ done: z.boolean() }),
    extraTools: {
      [REPORT_ERROR_TOOL_NAME]: createReportErrorTool(
        options.onError ?? (() => {}),
      ),
    },
    stopWhen: hasToolCall(REPORT_ERROR_TOOL_NAME),
    resolveResult: options.resolveResult,
  });
  return { agent, calls: () => calls };
}

describe("report_error as a structured terminal result", () => {
  it("returns without a validated response when report_error completes", async () => {
    const reported: ReportedError[] = [];
    const f = reportErrorAgent({
      input: { reason: "blocked", message: "Host is outside scope." },
      onError: (error) => reported.push(error),
    });

    await expect(f.agent.consume()).resolves.toBeUndefined();
    await f.agent.drained;

    expect(reported).toEqual([
      { reason: "blocked", message: "Host is outside scope." },
    ]);
    expect(f.calls()).toBe(1);
  });

  it("lets the resolver surface the reported error", async () => {
    const reported: ReportedError = {
      reason: "blocked",
      message: "Host is outside scope.",
    };
    const f = reportErrorAgent({
      input: reported,
      resolveResult: () => {
        throw new PentestReportedError(reported);
      },
    });

    await expect(f.agent.consume()).rejects.toMatchObject({
      name: "PentestReportedError",
      message: "Host is outside scope.",
      reason: "blocked",
    });
    await f.agent.drained;
    expect(f.calls()).toBe(1);
  });

  it("still rejects a run whose report_error call does not complete", async () => {
    const f = reportErrorAgent({ input: {} });
    const failure = await f.agent.consume().catch((error: unknown) => error);
    await f.agent.drained;

    expect(failure).toBeInstanceOf(Error);
    expect(failure).toMatchObject({
      message: "Structured agent ended without a validated response",
      sessionId: "ses_structured_report_error",
    });
    expect(failure).not.toMatchObject({ name: "PentestReportedError" });
  });
});

it("rejects interrupted report_error input when recovery never submits a terminal result", async () => {
  const reported = vi.fn();
  const resolveResult = vi.fn(() => ({ done: true }));
  const f = reportErrorAgent({ input: {}, onError: reported, resolveResult });
  observed.useRecovery = true;
  const doStream = vi
    .fn()
    .mockResolvedValueOnce({
      stream: simulateReadableStream({
        chunks: [
          {
            type: "tool-input-start",
            id: "partial-error",
            toolName: REPORT_ERROR_TOOL_NAME,
          },
          {
            type: "tool-input-delta",
            id: "partial-error",
            delta: '{"reason":"blocked","message":',
          },
          {
            type: "error",
            error: Object.assign(new TypeError("socket reset"), {
              code: "ECONNRESET",
            }),
          },
        ],
      }),
    })
    .mockResolvedValueOnce({
      stream: simulateReadableStream({
        chunks: [
          { type: "text-start", id: "done" },
          {
            type: "text-delta",
            id: "done",
            delta: "Stopped without a response",
          },
          { type: "text-end", id: "done" },
          {
            type: "finish",
            finishReason: { unified: "stop", raw: "stop" },
            usage: {
              inputTokens: {
                total: 1,
                noCache: 1,
                cacheRead: 0,
                cacheWrite: 0,
              },
              outputTokens: { total: 1, text: 1, reasoning: 0 },
            },
          },
        ],
      }),
    });
  observed.model = new MockLanguageModelV3({ doStream });
  await expect(f.agent.consume()).rejects.toThrow(
    "Structured agent ended without a validated response",
  );
  await f.agent.drained;
  expect(doStream).toHaveBeenCalledTimes(2);
  expect(reported).not.toHaveBeenCalled();
  expect(resolveResult).not.toHaveBeenCalled();
});
