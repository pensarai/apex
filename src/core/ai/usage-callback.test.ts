// Tests for the cache-aware usage callback (T6): every usage report carries
// cache-read and cache-write counters (zero when the provider supplies
// none), inputTokens stays inclusive of cached tokens, one normalization
// feeds both onCacheMetrics and the usage callback, and async callbacks are
// awaited before the step settles.

import type { LanguageModelV3StreamPart } from "@ai-sdk/provider";
import { APICallError, simulateReadableStream, stepCountIs } from "ai";
import { MockLanguageModelV3 } from "ai/test";
import { afterEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";
import {
  generateObjectResponse,
  normalizeStepUsage,
  onUsage,
  runWithStepContext,
} from "./ai";

// getProviderModel is patched so no provider keys are needed — the mock
// model serves protocol parts directly.
const mockState: { model: MockLanguageModelV3 | null } = { model: null };
vi.mock("./utils", async () => {
  const actual = await vi.importActual<typeof import("./utils")>("./utils");
  return {
    ...actual,
    getProviderModel: () => {
      if (!mockState.model) throw new Error("mock model not set");
      return mockState.model;
    },
  };
});

// Imported AFTER vi.mock so streamResponse/generateObjectResponse closures
// pick up the stubbed getProviderModel.
const { streamResponse } = await import("./ai");

// ---------------------------------------------------------------------------
// Mock fixtures
// ---------------------------------------------------------------------------

interface StepUsageSpec {
  usage: {
    inputTokens: number;
    outputTokens: number;
    inputTokenDetails?: {
      cacheReadTokens?: number;
      cacheWriteTokens?: number;
    };
  };
  providerMetadata?: Record<string, unknown>;
}

function textStepChunks(spec: StepUsageSpec): Array<Record<string, unknown>> {
  // The v3 protocol carries nested usage; the SDK normalizes it into the
  // inclusive inputTokens + inputTokenDetails the normalizer reads.
  const cacheRead = spec.usage.inputTokenDetails?.cacheReadTokens ?? 0;
  const cacheWrite = spec.usage.inputTokenDetails?.cacheWriteTokens ?? 0;
  return [
    { type: "stream-start", warnings: [] },
    { type: "text-start", id: "txt-1" },
    { type: "text-delta", id: "txt-1", delta: "hi" },
    { type: "text-end", id: "txt-1" },
    {
      type: "finish",
      finishReason: { unified: "stop", raw: "stop" },
      usage: {
        inputTokens: {
          total: spec.usage.inputTokens,
          noCache: spec.usage.inputTokens - cacheRead - cacheWrite,
          cacheRead,
          cacheWrite,
        },
        outputTokens: { total: spec.usage.outputTokens },
      },
      ...(spec.providerMetadata
        ? { providerMetadata: spec.providerMetadata }
        : {}),
    },
  ];
}

function oneStepModel(spec: StepUsageSpec): MockLanguageModelV3 {
  return new MockLanguageModelV3({
    doStream: async () => ({
      stream: simulateReadableStream({
        chunks: textStepChunks(
          spec,
        ) as unknown as Array<LanguageModelV3StreamPart>,
      }),
    }),
  });
}

type UsageCall = {
  modelId: string;
  inputTokens: number;
  outputTokens: number;
  context: {
    sessionId?: string;
    stepSeq?: number;
    cacheReadTokens: number;
    cacheWriteTokens: number;
    usageEventId?: string;
    occurredAt?: string;
  };
};

function setupUsageCallback(): UsageCall[] {
  const calls: UsageCall[] = [];
  onUsage((modelId, inputTokens, outputTokens, context) => {
    calls.push({ modelId, inputTokens, outputTokens, context });
  });
  return calls;
}

async function drain(stream: { fullStream: AsyncIterable<unknown> }) {
  for await (const _part of stream.fullStream) {
    // drain
  }
}

/**
 * Two steps: the first makes two tool calls, each invalid unless `valid` names
 * it; the first repair fails schema validation and later ones succeed. The
 * second step finishes with text.
 */
async function runRepairedSteps(valid: string[] = []): Promise<UsageCall[]> {
  const finish = (input: number, output: number, reason: string) => ({
    type: "finish",
    finishReason: { unified: reason, raw: reason },
    usage: {
      inputTokens: {
        total: input,
        noCache: input,
        cacheRead: 0,
        cacheWrite: 0,
      },
      outputTokens: { total: output },
    },
  });
  const invalidCall = (id: string) => ({
    type: "tool-call",
    toolCallId: id,
    toolName: "probe",
    input: valid.includes(id)
      ? '{"n":0}'
      : JSON.stringify({ n: `not a number for ${id}` }),
  });
  let streamCalls = 0;
  let repairCalls = 0;
  mockState.model = new MockLanguageModelV3({
    doStream: async () => {
      streamCalls += 1;
      const chunks =
        streamCalls === 1
          ? [
              { type: "stream-start", warnings: [] },
              invalidCall("call-1"),
              invalidCall("call-2"),
              finish(100, 10, "tool-calls"),
            ]
          : [
              { type: "stream-start", warnings: [] },
              { type: "text-start", id: "txt-2" },
              { type: "text-delta", id: "txt-2", delta: "done" },
              { type: "text-end", id: "txt-2" },
              finish(200, 5, "stop"),
            ];
      return {
        stream: simulateReadableStream({
          chunks: chunks as unknown as Array<LanguageModelV3StreamPart>,
        }),
      };
    },
    doGenerate: async ({ prompt }) => {
      repairCalls += 1;
      const callId = JSON.stringify(prompt).includes("for call-1")
        ? "call-1"
        : "call-2";
      return {
        content: [
          {
            type: "text",
            text: repairCalls === 1 ? '{"n":"still wrong"}' : '{"n":1}',
          },
        ],
        finishReason: { unified: "stop", raw: "stop" },
        response: { id: `response-${callId}` },
        warnings: [],
        usage: {
          inputTokens: {
            total: 30 + repairCalls,
            noCache: 30 + repairCalls,
            cacheRead: 0,
            cacheWrite: 0,
          },
          outputTokens: { total: 3, text: undefined, reasoning: undefined },
        },
      };
    },
  });
  const calls = setupUsageCallback();
  await runWithStepContext({ sessionId: "ses_usage" }, () =>
    drain(
      streamResponse({
        prompt: "hi",
        model: MODEL,
        silent: true,
        tools: {
          probe: {
            description: "test tool",
            inputSchema: z.object({ n: z.number() }),
            execute: async () => "ok",
          },
        },
        stopWhen: stepCountIs(2),
      }),
    ),
  );
  expect(repairCalls).toBe(2 - valid.length);
  return calls;
}

const MODEL = "claude-haiku-4-5";

afterEach(() => {
  onUsage(null);
  mockState.model = null;
});

// ---------------------------------------------------------------------------
// streamResponse — cache counters on the usage callback
// ---------------------------------------------------------------------------

describe("usage callback cache breakdown (streamResponse)", () => {
  it("no-cache usage emits both cache fields as zero", async () => {
    mockState.model = oneStepModel({
      usage: { inputTokens: 100, outputTokens: 20 },
    });
    const calls = setupUsageCallback();

    await drain(streamResponse({ prompt: "hi", model: MODEL, silent: true }));

    expect(calls).toHaveLength(1);
    expect(calls[0]?.modelId).toBe(MODEL);
    expect(calls[0]?.inputTokens).toBe(100);
    expect(calls[0]?.outputTokens).toBe(20);
    expect(calls[0]?.context.cacheReadTokens).toBe(0);
    expect(calls[0]?.context.cacheWriteTokens).toBe(0);
  });

  it("cache-read usage preserves inclusive input totals", async () => {
    mockState.model = oneStepModel({
      usage: { inputTokens: 1000, outputTokens: 50 },
      providerMetadata: { anthropic: { cacheReadInputTokens: 900 } },
    });
    const calls = setupUsageCallback();

    await drain(streamResponse({ prompt: "hi", model: MODEL, silent: true }));

    // 900 of the 1000 input tokens were cache reads — input stays inclusive.
    expect(calls[0]?.inputTokens).toBe(1000);
    expect(calls[0]?.context.cacheReadTokens).toBe(900);
    expect(calls[0]?.context.cacheWriteTokens).toBe(0);
  });

  it("cache-write usage preserves inclusive input totals", async () => {
    mockState.model = oneStepModel({
      usage: { inputTokens: 1000, outputTokens: 50 },
      providerMetadata: { anthropic: { cacheCreationInputTokens: 400 } },
    });
    const calls = setupUsageCallback();

    await drain(streamResponse({ prompt: "hi", model: MODEL, silent: true }));

    expect(calls[0]?.inputTokens).toBe(1000);
    expect(calls[0]?.context.cacheReadTokens).toBe(0);
    expect(calls[0]?.context.cacheWriteTokens).toBe(400);
  });

  it("mixed read/write usage emits both buckets", async () => {
    mockState.model = oneStepModel({
      usage: { inputTokens: 1000, outputTokens: 30 },
      providerMetadata: {
        anthropic: {
          cacheReadInputTokens: 900,
          cacheCreationInputTokens: 100,
        },
      },
    });
    const calls = setupUsageCallback();

    await drain(streamResponse({ prompt: "hi", model: MODEL, silent: true }));

    expect(calls[0]?.context.cacheReadTokens).toBe(900);
    expect(calls[0]?.context.cacheWriteTokens).toBe(100);
    expect(calls[0]?.inputTokens).toBe(1000);
  });

  it("responses cached input is not added to input twice", async () => {
    // OpenAI-Responses-style: cached tokens arrive via the SDK's normalized
    // inputTokenDetails (no anthropic providerMetadata). The cached tokens
    // are part of the 1000 input tokens — the callback must not report 1800.
    mockState.model = oneStepModel({
      usage: {
        inputTokens: 1000,
        outputTokens: 20,
        inputTokenDetails: { cacheReadTokens: 800 },
      },
    });
    const calls = setupUsageCallback();

    await drain(streamResponse({ prompt: "hi", model: MODEL, silent: true }));

    expect(calls[0]?.inputTokens).toBe(1000);
    expect(calls[0]?.context.cacheReadTokens).toBe(800);
  });

  it("usage callback fires exactly once per completed model step", async () => {
    let streamCall = 0;
    mockState.model = new MockLanguageModelV3({
      doStream: async () => {
        streamCall += 1;
        if (streamCall === 1) {
          // Step 1: a tool call (usage arrives with the finish part).
          return {
            stream: simulateReadableStream({
              chunks: [
                { type: "stream-start", warnings: [] },
                { type: "tool-input-start", id: "call-1", toolName: "probe" },
                { type: "tool-input-delta", id: "call-1", delta: "{}" },
                { type: "tool-input-end", id: "call-1" },
                {
                  type: "tool-call",
                  toolCallId: "call-1",
                  toolName: "probe",
                  input: "{}",
                },
                {
                  type: "finish",
                  finishReason: { unified: "tool-calls", raw: "tool_use" },
                  usage: {
                    inputTokens: {
                      total: 100,
                      noCache: 100,
                      cacheRead: 0,
                      cacheWrite: 0,
                    },
                    outputTokens: { total: 10 },
                  },
                },
              ] as unknown as Array<LanguageModelV3StreamPart>,
            }),
          };
        }
        // Step 2: plain text finish.
        return {
          stream: simulateReadableStream({
            chunks: [
              { type: "stream-start", warnings: [] },
              { type: "text-start", id: "txt-2" },
              { type: "text-delta", id: "txt-2", delta: "done" },
              { type: "text-end", id: "txt-2" },
              {
                type: "finish",
                finishReason: { unified: "stop", raw: "stop" },
                usage: {
                  inputTokens: {
                    total: 200,
                    noCache: 200,
                    cacheRead: 0,
                    cacheWrite: 0,
                  },
                  outputTokens: { total: 5 },
                },
              },
            ] as unknown as Array<LanguageModelV3StreamPart>,
          }),
        };
      },
    });
    const calls = setupUsageCallback();

    await drain(
      streamResponse({
        prompt: "hi",
        model: MODEL,
        silent: true,
        tools: {
          probe: {
            description: "test tool",
            inputSchema: z.object({}),
            execute: async () => "ok",
          },
        },
        stopWhen: stepCountIs(2),
      }),
    );

    expect(calls).toHaveLength(2);
    expect(calls.map((c) => c.inputTokens)).toEqual([100, 200]);
  });

  it("reports each step and each tool-repair call separately, never merged", async () => {
    const calls = await runRepairedSteps();

    expect(
      calls
        .map((c) => [
          c.context.usageEventId,
          c.inputTokens,
          c.outputTokens,
          c.context.stepSeq,
        ])
        .sort(([a], [b]) => String(a).localeCompare(String(b))),
    ).toEqual([
      ['ses_usage:0:["repair:call-1","response-call-1"]', 31, 3, 0],
      ['ses_usage:0:["repair:call-2","response-call-2"]', 32, 3, 0],
      ["ses_usage:0:0", 100, 10, 0],
      ["ses_usage:1:0", 200, 5, 1],
    ]);
    for (const call of calls) {
      expect(call.context.sessionId).toBe("ses_usage");
      expect(Date.parse(call.context.occurredAt ?? "")).not.toBeNaN();
    }
  });

  it("reports a context summary as its own call inside the step it precedes, with no step hook", async () => {
    const finish = (input: number) => ({
      type: "finish",
      finishReason: { unified: "stop", raw: "stop" },
      usage: {
        inputTokens: {
          total: input,
          noCache: input,
          cacheRead: 0,
          cacheWrite: 0,
        },
        outputTokens: { total: 4 },
      },
    });
    mockState.model = new MockLanguageModelV3({
      doStream: async ({ prompt }) => ({
        stream: simulateReadableStream({
          chunks: [
            { type: "stream-start", warnings: [] },
            { type: "response-metadata", id: "summary-response" },
            { type: "text-start", id: "t" },
            { type: "text-delta", id: "t", delta: "A compact summary" },
            { type: "text-end", id: "t" },
            finish(
              JSON.stringify(prompt).includes("Compact this conversation")
                ? 700
                : 90,
            ),
          ] as unknown as Array<LanguageModelV3StreamPart>,
        }),
      }),
    });
    const usageRecorder = vi.fn();

    await runWithStepContext({ sessionId: "ses_compact" }, () =>
      drain(
        streamResponse({
          prompt: "original task",
          model: MODEL,
          silent: true,
          messages: [{ role: "user", content: "irreducible ".repeat(100_000) }],
          usageRecorder,
        }),
      ),
    );

    expect(
      usageRecorder.mock.calls.map(([, input, , ctx]) => [
        ctx.usageEventId,
        input,
      ]),
    ).toEqual([
      ['ses_compact:0:["summary","summary-response"]', 700],
      ["ses_compact:0:0", 90],
    ]);
    expect(
      Date.parse(usageRecorder.mock.calls[0]?.[3].occurredAt),
    ).not.toBeNaN();
  });

  it("a replayed run reproduces the same usage ids for its steps and repairs", async () => {
    const ids = async () =>
      (await runRepairedSteps()).map((c) => c.context.usageEventId).sort();
    const first = await ids();
    onUsage(null);
    expect(await ids()).toEqual(first);
  });

  it("a replay that skips an earlier repair keeps the later repair's id", async () => {
    const ids = async (valid?: string[]) =>
      (await runRepairedSteps(valid)).map((c) => c.context.usageEventId);
    expect(await ids()).toContain(
      'ses_usage:0:["repair:call-2","response-call-2"]',
    );
    onUsage(null);
    const replayed = await ids(["call-1"]);
    expect(replayed).toContain(
      'ses_usage:0:["repair:call-2","response-call-2"]',
    );
    expect(replayed).not.toContain(
      'ses_usage:0:["repair:call-1","response-call-1"]',
    );
  });

  it("dates a retried step by the provider attempt that produced its usage", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      vi.setSystemTime(new Date("2026-01-31T23:59:59.000Z"));
      let attempts = 0;
      mockState.model = new MockLanguageModelV3({
        doStream: async () => {
          attempts += 1;
          if (attempts === 1) {
            vi.setSystemTime(new Date("2026-02-01T00:00:01.000Z"));
            throw new APICallError({
              message: "Service Unavailable",
              url: "https://provider.invalid",
              requestBodyValues: {},
              statusCode: 503,
              isRetryable: true,
            });
          }
          return {
            stream: simulateReadableStream({
              chunks: textStepChunks({
                usage: { inputTokens: 100, outputTokens: 10 },
              }) as unknown as Array<LanguageModelV3StreamPart>,
            }),
          };
        },
      });
      const calls = setupUsageCallback();

      await drain(streamResponse({ prompt: "hi", model: MODEL, silent: true }));

      expect(attempts).toBe(2);
      expect(calls).toHaveLength(1);
      expect(calls[0]?.context.occurredAt).toBe("2026-02-01T00:00:01.000Z");
    } finally {
      vi.useRealTimers();
    }
  });

  it("a deferred async usage callback is awaited before the step settles", async () => {
    mockState.model = oneStepModel({
      usage: { inputTokens: 100, outputTokens: 10 },
    });
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const seen: number[] = [];
    onUsage(async (_modelId, inputTokens) => {
      await gate;
      seen.push(inputTokens);
    });

    const result = streamResponse({ prompt: "hi", model: MODEL, silent: true });
    let drained = false;
    const consumed = (async () => {
      await drain(result);
      drained = true;
    })();

    await new Promise((resolve) => setTimeout(resolve, 25));
    // The step cannot settle while the usage callback is pending.
    expect(drained).toBe(false);
    expect(seen).toHaveLength(0);

    release();
    await consumed;
    expect(drained).toBe(true);
    expect(seen).toEqual([100]);
  });

  it("onCacheMetrics still receives the normalized cache metrics (session-usage path unchanged)", async () => {
    mockState.model = oneStepModel({
      usage: { inputTokens: 1000, outputTokens: 30 },
      providerMetadata: {
        anthropic: {
          cacheReadInputTokens: 900,
          cacheCreationInputTokens: 100,
        },
      },
    });
    const cacheEvents: Array<{
      cacheReadInputTokens: number;
      cacheCreationInputTokens: number;
    }> = [];

    await drain(
      streamResponse({
        prompt: "hi",
        model: MODEL,
        silent: true,
        onCacheMetrics: (m) => {
          cacheEvents.push(m);
        },
      }),
    );

    expect(cacheEvents).toEqual([
      { cacheReadInputTokens: 900, cacheCreationInputTokens: 100 },
    ]);
  });
});

// ---------------------------------------------------------------------------
// generateObjectResponse — same structure
// ---------------------------------------------------------------------------

describe("usage callback cache breakdown (generateObjectResponse)", () => {
  it("emits the same structure with cache from providerMetadata", async () => {
    mockState.model = new MockLanguageModelV3({
      doGenerate: async () => ({
        content: [{ type: "text", text: '{"result":"ok"}' }],
        finishReason: { unified: "stop", raw: "stop" },
        warnings: [],
        usage: {
          inputTokens: {
            total: 500,
            noCache: 100,
            cacheRead: 400,
            cacheWrite: 0,
          },
          outputTokens: { total: 40, text: undefined, reasoning: undefined },
        },
        providerMetadata: { anthropic: { cacheReadInputTokens: 400 } },
      }),
    });
    const calls = setupUsageCallback();

    const output = await generateObjectResponse({
      model: MODEL,
      schema: z.object({ result: z.string() }),
      prompt: "hi",
    });

    expect(output).toEqual({ result: "ok" });
    expect(calls).toHaveLength(1);
    expect(calls[0]?.inputTokens).toBe(500);
    expect(calls[0]?.outputTokens).toBe(40);
    expect(calls[0]?.context.cacheReadTokens).toBe(400);
    expect(calls[0]?.context.cacheWriteTokens).toBe(0);
  });

  it("emits zero cache counters when the provider supplies none", async () => {
    mockState.model = new MockLanguageModelV3({
      doGenerate: async () => ({
        content: [{ type: "text", text: '{"result":"ok"}' }],
        finishReason: { unified: "stop", raw: "stop" },
        warnings: [],
        usage: {
          inputTokens: { total: 50, noCache: 50, cacheRead: 0, cacheWrite: 0 },
          outputTokens: { total: 5, text: undefined, reasoning: undefined },
        },
      }),
    });
    const calls = setupUsageCallback();

    await generateObjectResponse({
      model: MODEL,
      schema: z.object({ result: z.string() }),
      prompt: "hi",
    });

    expect(calls).toHaveLength(1);
    expect(calls[0]?.context.cacheReadTokens).toBe(0);
    expect(calls[0]?.context.cacheWriteTokens).toBe(0);
  });

  it("routes usage to usageRecorder and skips the global callback", async () => {
    mockState.model = new MockLanguageModelV3({
      doGenerate: async () => ({
        content: [{ type: "text", text: '{"result":"ok"}' }],
        finishReason: { unified: "stop", raw: "stop" },
        warnings: [],
        usage: {
          inputTokens: { total: 50, noCache: 50, cacheRead: 0, cacheWrite: 0 },
          outputTokens: { total: 5, text: undefined, reasoning: undefined },
        },
      }),
    });
    const globalCalls = setupUsageCallback();
    const usageRecorder = vi.fn();

    await generateObjectResponse({
      model: MODEL,
      schema: z.object({ result: z.string() }),
      prompt: "hi",
      usageRecorder,
    });

    expect(usageRecorder).toHaveBeenCalledOnce();
    expect(usageRecorder).toHaveBeenCalledWith(MODEL, 50, 5, {
      cacheReadTokens: 0,
      cacheWriteTokens: 0,
      usageEventId: expect.any(String),
      occurredAt: expect.any(String),
    });
    expect(globalCalls).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------
// normalizeStepUsage — Anthropic normalization and precedence
// ---------------------------------------------------------------------------

describe("normalizeStepUsage", () => {
  it("anthropic cache creation and reads normalize correctly", () => {
    const normalized = normalizeStepUsage({
      usage: { inputTokens: 1000, outputTokens: 25 },
      providerMetadata: {
        anthropic: {
          cacheReadInputTokens: 700,
          cacheCreationInputTokens: 300,
        },
      },
    });
    expect(normalized).toEqual({
      inputTokens: 1000,
      outputTokens: 25,
      cacheReadTokens: 700,
      cacheWriteTokens: 300,
    });
  });

  it("anthropic providerMetadata wins over inputTokenDetails", () => {
    const normalized = normalizeStepUsage({
      usage: {
        inputTokens: 100,
        outputTokens: 1,
        inputTokenDetails: { cacheReadTokens: 999, cacheWriteTokens: 999 },
      },
      providerMetadata: { anthropic: { cacheReadInputTokens: 10 } },
    });
    expect(normalized.cacheReadTokens).toBe(10);
    // anthropic metadata only supplied the read; the write falls back.
    expect(normalized.cacheWriteTokens).toBe(999);
  });

  it("falls back to inputTokenDetails when anthropic metadata is absent", () => {
    const normalized = normalizeStepUsage({
      usage: {
        inputTokens: 100,
        outputTokens: 1,
        inputTokenDetails: { cacheReadTokens: 80, cacheWriteTokens: 20 },
      },
      providerMetadata: { openai: {} },
    });
    expect(normalized.cacheReadTokens).toBe(80);
    expect(normalized.cacheWriteTokens).toBe(20);
  });

  it("zeros when the provider supplies nothing", () => {
    const normalized = normalizeStepUsage({
      usage: { inputTokens: 10, outputTokens: 2 },
    });
    expect(normalized.cacheReadTokens).toBe(0);
    expect(normalized.cacheWriteTokens).toBe(0);
  });
});
