import { createAnthropic } from "@ai-sdk/anthropic";
import type {
  LanguageModelV3,
  LanguageModelV3StreamPart,
  LanguageModelV3StreamResult,
} from "@ai-sdk/provider";
import { createOpenRouter } from "@openrouter/ai-sdk-provider";
import {
  APICallError,
  RetryError,
  simulateReadableStream,
  stepCountIs,
} from "ai";
import { MockLanguageModelV3 } from "ai/test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { createUpdateGoalTool, goalStopCondition } from "../goals/tool";
import { setLogSink } from "../logger/structured";
import { createRunInferenceRecorder } from "../runtime/runInference";
import type { RunModelStore } from "../runtime/runModelStore";
import type { ModelRetryDecision } from "./inference-attempt";
import { createConcentrateModel } from "./providers/concentrate";
import {
  createPensarModel,
  PENSAR_SPEND_LIMIT_ERROR_CODE,
} from "./providers/pensar";

const state: { model?: LanguageModelV3 } = {};
vi.mock("./utils", async () => ({
  ...(await vi.importActual<typeof import("./utils")>("./utils")),
  getProviderModel: () => state.model,
}));
vi.mock("node:timers/promises", async () => ({
  ...(await vi.importActual<typeof import("node:timers/promises")>(
    "node:timers/promises",
  )),
  setTimeout: async () => undefined,
}));
const { generateObjectResponse, runWithStepContext, streamResponse } =
  await import("./ai");

const MODEL = "claude-haiku-4-5";
const usage = {
  inputTokens: { total: 100, noCache: 100, cacheRead: 0, cacheWrite: 0 },
  outputTokens: { total: 10, text: 10, reasoning: undefined },
};

const noUsage = {
  inputTokens: {
    total: undefined,
    noCache: undefined,
    cacheRead: undefined,
    cacheWrite: undefined,
  },
  outputTokens: { total: undefined, text: undefined, reasoning: undefined },
};

const emptyOther = () =>
  streamOf([
    {
      type: "finish",
      finishReason: { unified: "other", raw: "provider_eof" },
      usage: noUsage,
    },
  ]);

const emptyFinishDiagnostics = {
  model: MODEL,
  rawFinishReason: "provider_eof",
  inputTokens: null,
  outputTokens: null,
  totalTokens: null,
};

describe("empty provider endings", () => {
  it("retries an empty other ending with backoff without spending structured recovery", async () => {
    vi.spyOn(Math, "random").mockReturnValue(0.5);
    const captured: string[] = [];
    const { recorder, retries } = recordingRetries();
    const getFinalResponseMessages = vi.fn(() => []);
    const doStream = vi
      .fn()
      .mockImplementationOnce(async () => emptyOther())
      .mockImplementationOnce(async () => emptyOther())
      .mockImplementationOnce(async () => textStream("Recovered"));
    state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });

    setLogSink((line) => captured.push(line));
    try {
      const result = streamResponse({
        model: MODEL,
        prompt: "test prompt, not log metadata",
        silent: true,
        inferenceRecorder: recorder,
        getFinalResponseMessages,
      });
      await drain(result);
      expect(await result.finishReason).toBe("stop");
    } finally {
      setLogSink(null);
    }

    expect(doStream).toHaveBeenCalledTimes(3);
    expect(getFinalResponseMessages.mock.calls).toEqual([
      ["stop", expect.anything()],
    ]);
    expect(
      retries
        .filter((r) => r.authority === "stream-empty-finish")
        .map((r) => [r.count, r.delayMs]),
    ).toEqual([
      [1, 1500],
      [2, 3000],
    ]);
    expect(captured.map((line) => JSON.parse(line))).toContainEqual(
      expect.objectContaining({
        msg: "Retrying empty provider response",
        attempt: 1,
        maxRetries: 6,
        finishReason: "other",
        ...emptyFinishDiagnostics,
      }),
    );
    expect(captured.join("\n")).not.toContain("test prompt, not log metadata");
  });

  it("preserves rejected submissions in steps after an empty ending retry", async () => {
    const submit = vi.fn(async () => "accepted");
    const doStream = vi
      .fn()
      .mockImplementationOnce(async () =>
        streamOf([
          {
            type: "tool-call",
            toolCallId: "rejected",
            toolName: "submit_result",
            input: "{}",
          },
          {
            type: "finish",
            finishReason: { unified: "tool-calls", raw: "tool_use" },
            usage,
          },
        ]),
      )
      .mockImplementationOnce(async () => emptyOther())
      .mockImplementationOnce(async () => textStream("Done"));
    state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });

    const result = streamResponse({
      model: MODEL,
      prompt: "p",
      silent: true,
      getPendingMessages: async () => [],
      stopWhen: stepCountIs(8),
      tools: {
        submit_result: {
          inputSchema: z.object({ value: z.string() }),
          execute: submit,
        },
      },
    });
    await drain(result);

    expect(doStream).toHaveBeenCalledTimes(3);
    expect(submit).not.toHaveBeenCalled();
    expect(
      (await result.steps).flatMap((step) => step.toolCalls),
    ).toContainEqual(
      expect.objectContaining({
        toolCallId: "rejected",
        toolName: "submit_result",
      }),
    );
  });

  it("hands a persistent empty ending to structured recovery after six retries", async () => {
    const { recorder, retries } = recordingRetries();
    const getFinalResponseMessages = vi.fn(() => []);
    const doStream = vi.fn(async () => emptyOther());
    state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });

    const result = streamResponse({
      model: MODEL,
      prompt: "p",
      silent: true,
      inferenceRecorder: recorder,
      getFinalResponseMessages,
    });
    await drain(result);

    expect(await result.finishReason).toBe("other");
    expect(doStream).toHaveBeenCalledTimes(7);
    expect(
      retries.filter((r) => r.authority === "stream-empty-finish"),
    ).toHaveLength(6);
    expect(getFinalResponseMessages).toHaveBeenCalledExactlyOnceWith(
      "other",
      emptyFinishDiagnostics,
    );
  });

  it("does not retry an other ending that reported usage", async () => {
    const getFinalResponseMessages = vi.fn(() => []);
    const doStream = vi.fn(async () =>
      streamOf([
        {
          type: "finish",
          finishReason: { unified: "other", raw: "provider_eof" },
          usage,
        },
      ]),
    );
    state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });

    await drain(
      streamResponse({
        model: MODEL,
        prompt: "p",
        silent: true,
        getFinalResponseMessages,
      }),
    );

    expect(doStream).toHaveBeenCalledTimes(1);
    expect(getFinalResponseMessages).toHaveBeenCalledOnce();
  });

  it("retries empty endings without getPendingMessages or getFinalResponseMessages", async () => {
    const doStream = vi
      .fn<() => Promise<LanguageModelV3StreamResult>>()
      .mockResolvedValueOnce(emptyOther())
      .mockResolvedValueOnce(textStream("recovered"));
    state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });

    const result = streamResponse({
      model: MODEL,
      prompt: "p",
      silent: true,
    });
    await drain(result);

    expect(doStream).toHaveBeenCalledTimes(2);
    expect(await result.text).toBe("recovered");
    expect(await result.finishReason).toBe("stop");
  });

  it("retries empty endings on stepCountIs(1) without burning the step budget", async () => {
    const doStream = vi
      .fn<() => Promise<LanguageModelV3StreamResult>>()
      .mockResolvedValueOnce(emptyOther())
      .mockResolvedValueOnce(emptyOther())
      .mockResolvedValueOnce(textStream("done"));
    state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });

    const result = streamResponse({
      model: MODEL,
      prompt: "p",
      silent: true,
      stopWhen: stepCountIs(1),
    });
    await drain(result);

    expect(doStream).toHaveBeenCalledTimes(3);
    expect(await result.text).toBe("done");
    expect(await result.steps).toHaveLength(1);
  });

  it("retries empty endings on the final step of stepCountIs(2)", async () => {
    const doStream = vi
      .fn<() => Promise<LanguageModelV3StreamResult>>()
      .mockResolvedValueOnce(
        streamOf([
          {
            type: "tool-call",
            toolCallId: "tc-1",
            toolName: "ping",
            input: "{}",
          },
          {
            type: "finish",
            finishReason: { unified: "tool-calls", raw: "tool_use" },
            usage,
          },
        ]),
      )
      .mockResolvedValueOnce(emptyOther())
      .mockResolvedValueOnce(textStream("final-answer"));
    state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });

    const result = streamResponse({
      model: MODEL,
      prompt: "p",
      silent: true,
      stopWhen: stepCountIs(2),
      activeTools: ["ping"],
      tools: {
        ping: {
          description: "ping",
          inputSchema: z.object({}),
          execute: async () => "pong",
        },
      },
    });
    await drain(result);

    expect(doStream).toHaveBeenCalledTimes(3);
    expect(await result.text).toBe("final-answer");
    expect(await result.steps).toHaveLength(2);
  });

  it("does not fire onStepFinish or onFinish on retried empty attempts", async () => {
    const onStepFinish = vi.fn();
    const onFinish = vi.fn();
    const doStream = vi
      .fn<() => Promise<LanguageModelV3StreamResult>>()
      .mockResolvedValueOnce(emptyOther())
      .mockResolvedValueOnce(emptyOther())
      .mockResolvedValueOnce(textStream("ok"));
    state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });

    const result = streamResponse({
      model: MODEL,
      prompt: "p",
      silent: true,
      onStepFinish,
      onFinish,
    });
    await drain(result);

    expect(doStream).toHaveBeenCalledTimes(3);
    expect(onStepFinish).toHaveBeenCalledTimes(1);
    expect(onFinish).toHaveBeenCalledTimes(1);
    expect(await result.text).toBe("ok");
  });
});

function recordingRetries() {
  const retries: ModelRetryDecision[] = [];
  const store = {
    startModelAttempt: async () => {},
    observeModelToolCall: async () => {},
    settleModelAttempt: async () => {},
    recordRetry: async (
      _r: string,
      _e: string,
      decision: ModelRetryDecision,
    ) => {
      retries.push(decision);
    },
    listModelAttempts: async () => [],
    listRetries: async () => [],
  } as unknown as RunModelStore;
  return {
    retries,
    recorder: createRunInferenceRecorder({
      runId: "run_stream_recovery",
      executionAttemptId: "exec_00000000-0000-4000-8000-000000000002",
      store,
    }),
  };
}

function streamOf(chunks: LanguageModelV3StreamPart[]) {
  return { stream: simulateReadableStream({ chunks }) };
}

function textStream(text: string): LanguageModelV3StreamResult {
  return streamOf([
    { type: "text-start", id: "t0" },
    { type: "text-delta", id: "t0", delta: text },
    { type: "text-end", id: "t0" },
    { type: "finish", finishReason: { unified: "stop", raw: "stop" }, usage },
  ]);
}

function rateLimited(): LanguageModelV3StreamResult {
  return streamOf([
    { type: "stream-start", warnings: [] },
    { type: "error", error: new Error("rate limit exceeded") },
  ]);
}

it.each([
  "step callback",
  "primary usage write",
] as const)("does not retry a hosted turn when its %s fails alongside a provider error", async (write) => {
  const failure = new Error("Hosted step write failed");
  const started = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  const rejectWrite = vi.fn(async () => {
    started.resolve();
    await release.promise;
    throw failure;
  });
  const finish = {
    type: "finish",
    finishReason: { unified: "stop", raw: "stop" },
    usage,
  } satisfies LanguageModelV3StreamPart;
  const doStream = vi
    .fn(async () => textStream("Incorrect retry"))
    .mockImplementationOnce(async () =>
      streamOf([
        { type: "text-start", id: "first" },
        { type: "text-delta", id: "first", delta: "First attempt" },
        { type: "text-end", id: "first" },
        { type: "error", error: new Error("rate limit exceeded") },
        finish,
      ]),
    );
  state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
  const getTurnContinuation = vi.fn(async () => undefined);
  const consumed = drain(
    streamResponse({
      prompt: "synthetic input",
      model: MODEL,
      silent: true,
      getTurnContinuation,
      ...(write === "step callback"
        ? { onStepFinish: rejectWrite }
        : { usageRecorder: rejectWrite }),
    }),
  );
  void consumed.catch(() => {});
  await started.promise;
  expect(doStream).toHaveBeenCalledOnce();
  release.resolve();
  await expect(consumed).rejects.toBe(failure);
  expect(rejectWrite).toHaveBeenCalledOnce();
  expect(doStream).toHaveBeenCalledOnce();
  expect(getTurnContinuation).not.toHaveBeenCalled();
});

it.each([
  "stalled",
  "rejected",
] as const)("bounds Stop while a hosted step write is %s", async (outcome) => {
  vi.useFakeTimers();
  const abort = new AbortController();
  const started = Promise.withResolvers<void>();
  const write = Promise.withResolvers<void>();
  const failure = new Error("Hosted step write failed");
  try {
    const doStream = vi.fn(async () => ({
      stream: new ReadableStream<LanguageModelV3StreamPart>({
        start(controller) {
          controller.enqueue({ type: "text-start", id: "first" });
          controller.enqueue({
            type: "text-delta",
            id: "first",
            delta: "First attempt",
          });
          controller.enqueue({ type: "text-end", id: "first" });
          controller.enqueue({
            type: "finish",
            finishReason: { unified: "stop", raw: "stop" },
            usage,
          });
          controller.close();
        },
      }),
    }));
    state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
    const getTurnContinuation = vi.fn(async () => undefined);
    const result = streamResponse({
      prompt: "synthetic input",
      model: MODEL,
      silent: true,
      abortSignal: abort.signal,
      getTurnContinuation,
      onStepFinish: async () => {
        started.resolve();
        await write.promise;
      },
    });
    const stream = result.fullStream[Symbol.asyncIterator]();
    await stream.next();
    void Promise.resolve(result.text).catch(() => {});
    await started.promise;
    abort.abort();
    const rejected = vi.fn();
    const stopped = stream.return?.();
    void stopped?.catch(rejected);
    await vi.advanceTimersByTimeAsync(29_999);
    expect(rejected).not.toHaveBeenCalled();
    if (outcome === "rejected") write.reject(failure);
    await vi.advanceTimersByTimeAsync(1);
    expect(rejected).toHaveBeenCalledExactlyOnceWith(
      outcome === "rejected"
        ? failure
        : expect.objectContaining({ name: "ModelStreamDrainTimeoutError" }),
    );
    expect(doStream).toHaveBeenCalledOnce();
    expect(getTurnContinuation).not.toHaveBeenCalled();
  } finally {
    write.resolve();
    vi.useRealTimers();
  }
});

function probeCall(): LanguageModelV3StreamResult {
  return streamOf([
    { type: "stream-start", warnings: [] },
    {
      type: "tool-call",
      toolCallId: "tc_probe",
      toolName: "probe",
      input: JSON.stringify({ target: "a" }),
    },
    {
      type: "finish",
      finishReason: { unified: "tool-calls", raw: "tool_use" },
      usage,
    },
  ]);
}

async function drain(stream: { fullStream: AsyncIterable<unknown> }) {
  for await (const _part of stream.fullStream) {
    /* consume */
  }
}

const rateLimitCounts = (retries: ModelRetryDecision[]) =>
  retries
    .filter((r) => r.authority === "stream-rate-limit")
    .map((r) => [r.count, r.delayMs]);

beforeEach(() => {
  state.model = undefined;
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

function apiError(statusCode: number) {
  return new APICallError({
    message: "Bedrock is unable to process your request.",
    url: "https://example.test",
    requestBodyValues: {},
    statusCode,
    isRetryable: [429, 503, 529].includes(statusCode),
  });
}

function retryErrorOf(statusCode: number) {
  const last = apiError(statusCode);
  return new RetryError({
    message: "Failed after 4 attempts.",
    reason: "maxRetriesExceeded",
    errors: [last],
  });
}

describe("rate-limit detection of SDK errors", () => {
  it.each([
    ["Workspace", "flat"],
    ["Per-user", "flat"],
    ["Workspace", "nested"],
    ["Per-user", "nested"],
  ])("stops after the first request for a %s monthly budget denial with a %s body", async (scope, shape) => {
    const message = `${scope} Apex spend limit reached ($20.00/month)`;
    const budget = { currentSpend: 20, limit: 20, remaining: 0 };
    const data =
      shape === "nested"
        ? { error: { code: "RATE_LIMIT_EXCEEDED", message, ...budget } }
        : { error: message, ...budget };
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async () => Response.json(data, { status: 429 }));
    state.model = createPensarModel("global.zai.glm-5.4", {
      apiKey: "test-key",
      baseUrl: "https://gateway.example.test",
    });
    const { recorder, retries } = recordingRetries();

    await expect(
      drain(
        streamResponse({
          prompt: "p",
          model: MODEL,
          silent: true,
          inferenceRecorder: recorder,
        }),
      ),
    ).rejects.toMatchObject({
      code: PENSAR_SPEND_LIMIT_ERROR_CODE,
      statusCode: 429,
      isRetryable: false,
      message: `Pensar streaming error (429): ${message}`,
      data,
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(retries).toEqual([]);
  });

  it("recovers from an Anthropic rate_limit_error in the first stream event", async () => {
    const sse = (events: object[]) =>
      new Response(
        events.map((event) => `data: ${JSON.stringify(event)}\n\n`).join(""),
        {
          headers: { "Content-Type": "text/event-stream" },
        },
      );
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockImplementationOnce(async () =>
        sse([
          {
            type: "error",
            error: { type: "rate_limit_error", message: "Rate limit exceeded" },
          },
        ]),
      )
      .mockImplementationOnce(async () =>
        sse([
          {
            type: "content_block_start",
            index: 0,
            content_block: { type: "text", text: "" },
          },
          {
            type: "content_block_delta",
            index: 0,
            delta: { type: "text_delta", text: "Recovered" },
          },
          { type: "content_block_stop", index: 0 },
          {
            type: "message_delta",
            delta: { stop_reason: "end_turn" },
            usage: { output_tokens: 1 },
          },
          { type: "message_stop" },
        ]),
      );
    state.model = createAnthropic({ apiKey: "test-key", fetch: fetchMock })(
      MODEL,
    );
    const { recorder, retries } = recordingRetries();
    const result = streamResponse({
      prompt: "p",
      model: MODEL,
      silent: true,
      inferenceRecorder: recorder,
    });

    await drain(result);
    await expect(result.text).resolves.toBe("Recovered");
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(rateLimitCounts(retries)).toHaveLength(1);
  });

  it("recovers from an OpenRouter 429 embedded in an HTTP 200 response", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockImplementationOnce(async () =>
        Response.json({ error: { code: 429, message: "Rate limit exceeded" } }),
      )
      .mockImplementationOnce(async () =>
        Response.json({
          id: "completion",
          created: 0,
          model: "anthropic/claude-haiku-4.5",
          choices: [
            {
              index: 0,
              message: { role: "assistant", content: '{"answer":"Recovered"}' },
              finish_reason: "stop",
            },
          ],
        }),
      );
    state.model = createOpenRouter({ apiKey: "test-key", fetch: fetchMock })(
      "anthropic/claude-haiku-4.5",
    );
    const { recorder, retries } = recordingRetries();

    await expect(
      generateObjectResponse({
        prompt: "p",
        model: MODEL,
        schema: z.object({ answer: z.string() }),
        inferenceRecorder: recorder,
      }),
    ).resolves.toEqual({ answer: "Recovered" });
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(retries).toEqual([
      expect.objectContaining({ authority: "object-rate-limit", count: 1 }),
    ]);
  });

  it("retries temporary Gateway token throttling", async () => {
    const events = [
      {
        type: "content_block_start",
        index: 0,
        content_block: { type: "text" },
      },
      {
        type: "content_block_delta",
        index: 0,
        delta: { type: "text_delta", text: "Recovered" },
      },
      { type: "content_block_stop", index: 0 },
      { type: "message_delta", delta: { stop_reason: "end_turn" } },
    ];
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementationOnce(async () =>
        Response.json(
          {
            error: "Rate limit exceeded: tokens per minute limit reached",
            currentTokens: 100,
            limit: 100,
          },
          { status: 429 },
        ),
      )
      .mockImplementationOnce(
        async () =>
          new Response(
            events
              .map((event) => `data: ${JSON.stringify(event)}\n\n`)
              .join(""),
          ),
      );
    state.model = createPensarModel("global.zai.glm-5.4", {
      apiKey: "test-key",
      baseUrl: "https://gateway.example.test",
    });
    const { recorder, retries } = recordingRetries();
    const result = streamResponse({
      prompt: "p",
      model: MODEL,
      silent: true,
      inferenceRecorder: recorder,
    });

    await drain(result);
    await expect(result.text).resolves.toBe("Recovered");
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(rateLimitCounts(retries)).toHaveLength(1);
  });

  it.each([
    ["a bare 429 APICallError", () => apiError(429), 4],
    ["a bare 503 APICallError", () => apiError(503), 4],
    ["a bare 529 APICallError", () => apiError(529), 4],
    ["a RetryError wrapping a 503", () => retryErrorOf(503), 1],
  ])("retries %s", async (_name, makeError, failedAttempts) => {
    vi.useFakeTimers();
    vi.spyOn(Math, "random").mockReturnValue(0.5);
    const { recorder, retries } = recordingRetries();
    const doStream = vi.fn<() => Promise<LanguageModelV3StreamResult>>();
    for (let i = 0; i < failedAttempts; i++) {
      doStream.mockImplementationOnce(async () => {
        throw makeError();
      });
    }
    doStream.mockImplementationOnce(async () => textStream("Recovered"));
    state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });

    const consumed = drain(
      streamResponse({
        prompt: "p",
        model: MODEL,
        silent: true,
        inferenceRecorder: recorder,
      }),
    );

    await vi.advanceTimersByTimeAsync(20_000);
    await consumed;
    expect(doStream).toHaveBeenCalledTimes(failedAttempts + 1);
    expect(rateLimitCounts(retries)).toEqual([[1, 750]]);
  });

  it("does not retry a RetryError wrapping a 400", async () => {
    const { recorder, retries } = recordingRetries();
    const doStream = vi.fn(async () => {
      throw retryErrorOf(400);
    });
    state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });

    await expect(
      drain(
        streamResponse({
          prompt: "p",
          model: MODEL,
          silent: true,
          inferenceRecorder: recorder,
        }),
      ),
    ).rejects.toThrow("Failed after 4 attempts.");

    expect(doStream).toHaveBeenCalledTimes(1);
    expect(rateLimitCounts(retries)).toEqual([]);
  });
});

describe("stream recovery is one logical stream", () => {
  it("uses jittered exponential backoff across consecutive retries", async () => {
    vi.spyOn(Math, "random").mockReturnValue(0.5);
    const { recorder, retries } = recordingRetries();
    const doStream = vi
      .fn()
      .mockImplementationOnce(async () => rateLimited())
      .mockImplementationOnce(async () => rateLimited())
      .mockImplementationOnce(async () => rateLimited())
      .mockImplementationOnce(async () => textStream("Recovered"));
    state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });

    await drain(
      streamResponse({
        prompt: "p",
        model: MODEL,
        silent: true,
        inferenceRecorder: recorder,
      }),
    );

    expect(doStream).toHaveBeenCalledTimes(4);
    expect(rateLimitCounts(retries)).toEqual([
      [1, 750],
      [2, 1500],
      [3, 3000],
    ]);
  });

  it("gives up after MAX_RATE_LIMIT_RETRIES consecutive rate limits", async () => {
    vi.spyOn(Math, "random").mockReturnValue(0.5);
    const { recorder, retries } = recordingRetries();
    const doStream = vi.fn(async () => rateLimited());
    state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });

    await expect(
      drain(
        streamResponse({
          prompt: "p",
          model: MODEL,
          silent: true,
          inferenceRecorder: recorder,
        }),
      ),
    ).rejects.toThrow("rate limit exceeded");

    expect(doStream).toHaveBeenCalledTimes(21);
    expect(rateLimitCounts(retries).map(([count]) => count)).toEqual(
      Array.from({ length: 20 }, (_, i) => i + 1),
    );
    expect(
      rateLimitCounts(retries)
        .slice(5)
        .map(([, delayMs]) => delayMs),
    ).toEqual(Array(15).fill(22500));
  });

  it("restarts the count once a step completes between failures", async () => {
    const { recorder, retries } = recordingRetries();
    const doStream = vi
      .fn()
      .mockImplementationOnce(async () => rateLimited())
      .mockImplementationOnce(async () => probeCall())
      .mockImplementationOnce(async () => rateLimited())
      .mockImplementationOnce(async () => textStream("Done"));
    state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });

    await drain(
      streamResponse({
        prompt: "p",
        model: MODEL,
        silent: true,
        inferenceRecorder: recorder,
        stopWhen: stepCountIs(5),
        tools: {
          probe: {
            inputSchema: z.object({ target: z.string() }),
            execute: async () => "probed",
          },
        },
      }),
    );

    expect(doStream).toHaveBeenCalledTimes(4);
    expect(rateLimitCounts(retries).map(([count]) => count)).toEqual([1, 1]);
  });

  it("resolves result fields from the attempt that recovered", async () => {
    const { recorder } = recordingRetries();
    const doStream = vi
      .fn()
      .mockImplementationOnce(async () => rateLimited())
      .mockImplementationOnce(async () => textStream("Recovered"));
    state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });

    const result = streamResponse({
      prompt: "p",
      model: MODEL,
      silent: true,
      inferenceRecorder: recorder,
    });
    const responseBeforeConsumption = result.response;
    await drain(result);

    expect(await result.text).toBe("Recovered");
    expect((await result.steps).at(-1)?.text).toBe("Recovered");
    for (const response of [
      await responseBeforeConsumption,
      await result.response,
    ]) {
      expect(response.messages).toEqual([
        {
          role: "assistant",
          content: [
            expect.objectContaining({ type: "text", text: "Recovered" }),
          ],
        },
      ]);
    }
  });

  it("keeps the original attempt's fields when nothing was recovered", async () => {
    state.model = new MockLanguageModelV3({
      modelId: MODEL,
      doStream: async () => textStream("First"),
    });

    const result = streamResponse({ prompt: "p", model: MODEL, silent: true });
    await drain(result);

    expect(await result.text).toBe("First");
    expect(await result.finishReason).toBe("stop");
  });

  it("does not wait on a fullStream that was read but never iterated", async () => {
    state.model = new MockLanguageModelV3({
      modelId: MODEL,
      doStream: async () => textStream("Unread"),
    });

    const result = streamResponse({ prompt: "p", model: MODEL, silent: true });
    void result.fullStream;

    expect(await result.text).toBe("Unread");
  });
});

describe("a step that a streamed provider error ends", () => {
  const providerError = (statusCode: number, message: string) =>
    new APICallError({
      message,
      url: "https://example.test",
      requestBodyValues: {},
      statusCode,
      isRetryable: statusCode === 429,
    });
  const throttle = providerError(429, "Too many requests");
  const overflow = providerError(400, "prompt is too long: 300000 tokens");
  const rejected = "{}";
  const accepted = JSON.stringify({ status: "blocked", summary: "No access" });

  it.each([
    ["throttle", "rejected", throttle, rejected],
    ["throttle", "accepted", throttle, accepted],
    ["overflow", "rejected", overflow, rejected],
    ["overflow", "accepted", overflow, accepted],
  ])("is discarded and run again: %s after a goal update that was %s", async (_error, _update, error, input) => {
    let mainCalls = 0;
    state.model = new MockLanguageModelV3({
      modelId: MODEL,
      doStream: async ({ prompt }) => {
        if (JSON.stringify(prompt).includes("Compact this conversation"))
          return textStream("summary");
        return ++mainCalls === 1
          ? streamOf([
              {
                type: "tool-call",
                toolCallId: "goal",
                toolName: "update_goal",
                input,
              },
              { type: "error", error },
            ])
          : textStream("done");
      },
    });

    const stream = streamResponse({
      prompt: "p",
      model: MODEL,
      harness: "general",
      tools: { update_goal: createUpdateGoalTool() },
      stopWhen: [stepCountIs(5), goalStopCondition],
      silent: true,
    });
    await drain(stream);

    expect(mainCalls).toBe(2);
    expect(await stream.text).toBe("done");
    expect((await stream.steps).map((step) => step.finishReason)).toEqual([
      "stop",
    ]);
  });
});

describe("accounting across a compaction", () => {
  const contextOverflow = () =>
    new APICallError({
      message: "prompt is too long: 300000 tokens > 200000 maximum",
      url: "https://example.test",
      requestBodyValues: {},
      statusCode: 400,
      isRetryable: false,
    });
  const isSummary = (prompt: unknown) =>
    JSON.stringify(prompt).includes("Compact this conversation");

  /** One tool step, then an overflow the provider streams after the request was accepted. */
  function overflowAfterOneStep(summary = () => textStream("summary")) {
    let mainCalls = 0;
    return new MockLanguageModelV3({
      modelId: MODEL,
      doStream: async ({ prompt }) => {
        if (isSummary(prompt)) return summary();
        if (++mainCalls === 1) return probeCall();
        if (mainCalls === 2)
          return streamOf([
            { type: "stream-start", warnings: [] },
            { type: "error", error: contextOverflow() },
          ]);
        return textStream("done");
      },
    });
  }

  const probe = () => ({
    probe: {
      inputSchema: z.object({ target: z.string() }),
      execute: async () => "probed",
    },
  });

  it("records the summary's usage once, whatever the caller's cache callback does", async () => {
    state.model = overflowAfterOneStep(() =>
      streamOf([
        { type: "response-metadata", id: "summary-response" },
        { type: "text-start", id: "t0" },
        { type: "text-delta", id: "t0", delta: "summary" },
        { type: "text-end", id: "t0" },
        {
          type: "finish",
          finishReason: { unified: "stop", raw: "stop" },
          usage: {
            ...usage,
            inputTokens: {
              total: 100,
              noCache: 60,
              cacheRead: 40,
              cacheWrite: 0,
            },
          },
        },
      ]),
    );
    const recorded: Array<[string, string | undefined]> = [];
    const reported: string[] = [];

    await runWithStepContext({ sessionId: "ses_summary" }, () =>
      drain(
        streamResponse({
          prompt: "p",
          model: MODEL,
          tools: probe(),
          stopWhen: stepCountIs(5),
          silent: true,
          onCacheMetrics: () => {
            throw new Error("cache metrics consumer unavailable");
          },
          onStepFinish: (step) => {
            reported.push(step.response.id);
          },
          usageRecorder: async (model, _input, _output, context) => {
            recorded.push([model, context?.usageEventId]);
          },
        }),
      ),
    );

    expect(reported.filter((id) => id === "summarization")).toHaveLength(1);
    // The overflowed call consumes no seq; the summary shares the step it precedes.
    expect(recorded.map(([, usageEventId]) => usageEventId)).toEqual([
      "ses_summary:0:0",
      'ses_summary:1:["summary","summary-response"]',
      "ses_summary:1:0",
    ]);
    expect(recorded.every(([model]) => model === MODEL)).toBe(true);
  });

  it("keeps the steps and usage completed before the compaction", async () => {
    state.model = overflowAfterOneStep();

    const stream = streamResponse({
      prompt: "p",
      model: MODEL,
      tools: probe(),
      stopWhen: stepCountIs(5),
      silent: true,
    });
    let finish: unknown;
    for await (const part of stream.fullStream)
      if (part.type === "finish") finish = part.totalUsage;

    const steps = await stream.steps;
    expect(steps.map((step) => step.finishReason)).toEqual([
      "tool-calls",
      "stop",
    ]);
    expect(await stream.totalUsage).toEqual(
      expect.objectContaining({ inputTokens: 200, outputTokens: 20 }),
    );
    expect(finish).toEqual(await stream.totalUsage);
  });
});

describe("idle recovery exhaustion with owned provider streams", () => {
  it("drains every stalled attempt and stops after three resumes", async () => {
    const nativeTimeout = globalThis.setTimeout;
    const timer = vi
      .spyOn(globalThis, "setTimeout")
      .mockImplementation(((
        callback: (...args: unknown[]) => void,
        delay?: number,
        ...args: unknown[]
      ) =>
        nativeTimeout(
          callback,
          delay === 300_000 ? 100 : delay,
          ...args,
        )) as typeof setTimeout);
    const { recorder, retries } = recordingRetries();
    const lifecycle: string[] = [];
    const signals: AbortSignal[] = [];
    const controllers: ReadableStreamDefaultController<LanguageModelV3StreamPart>[] =
      [];
    const cancelled = new Set<number>();
    const barriers = Array.from({ length: 4 }, () => ({
      started: Promise.withResolvers<void>(),
      release: Promise.withResolvers<void>(),
    }));
    let settled = false;
    let attempts = 0;
    state.model = new MockLanguageModelV3({
      modelId: MODEL,
      doStream: async ({ abortSignal }) => {
        const attempt = ++attempts;
        if (attempt > 8) throw new Error("diagnostic runaway guard");
        lifecycle.push(`start:${attempt}`);
        if (!abortSignal) throw new Error("missing attempt abort signal");
        signals.push(abortSignal);
        return {
          stream: new ReadableStream<LanguageModelV3StreamPart>({
            start(controller) {
              controllers.push(controller);
              controller.enqueue({ type: "stream-start", warnings: [] });
              controller.enqueue({ type: "text-start", id: `t${attempt}` });
              controller.enqueue({
                type: "text-delta",
                id: `t${attempt}`,
                delta: "partial",
              });
            },
            async cancel() {
              cancelled.add(attempt);
              lifecycle.push(`cancel:${attempt}`);
              barriers[attempt - 1].started.resolve();
              await barriers[attempt - 1].release.promise;
              lifecycle.push(`drained:${attempt}`);
            },
          }),
        };
      },
    });
    const result = drain(
      streamResponse({
        prompt: "synthetic idle probe",
        model: MODEL,
        silent: true,
        inferenceRecorder: recorder,
      }),
    ).then(
      () => {
        settled = true;
        return undefined;
      },
      (error: unknown) => {
        settled = true;
        return error;
      },
    );
    try {
      for (let i = 0; i < barriers.length; i++) {
        await barriers[i].started.promise;
        await new Promise((resolve) => nativeTimeout(resolve, 150));
        expect(attempts).toBe(i + 1);
        expect(settled).toBe(false);
        expect(lifecycle.at(-1)).toBe(`cancel:${i + 1}`);
        barriers[i].release.resolve();
      }
      expect(await result).toMatchObject({ name: "StreamIdleTimeoutError" });
      expect(attempts).toBe(4);
      expect(
        retries
          .filter((r) => r.authority === "stream-idle")
          .map((r) => r.count),
      ).toEqual([1, 2, 3]);
      expect(lifecycle).toEqual(
        [1, 2, 3, 4].flatMap((i) => [
          `start:${i}`,
          `cancel:${i}`,
          `drained:${i}`,
        ]),
      );
      expect(signals.every((signal) => signal.aborted)).toBe(true);
    } finally {
      barriers.forEach((barrier) => {
        barrier.release.resolve();
      });
      controllers.forEach((controller, index) => {
        if (!cancelled.has(index + 1)) controller.close();
      });
      timer.mockRestore();
    }
  });

  it("returns recovered fields after a stalled attempt has drained", async () => {
    const nativeTimeout = globalThis.setTimeout;
    const timer = vi
      .spyOn(globalThis, "setTimeout")
      .mockImplementation(((
        callback: (...args: unknown[]) => void,
        delay?: number,
        ...args: unknown[]
      ) =>
        nativeTimeout(
          callback,
          delay === 300_000 ? 100 : delay,
          ...args,
        )) as typeof setTimeout);
    let drained = false;
    const doStream = vi
      .fn()
      .mockImplementationOnce(async () => ({
        stream: new ReadableStream<LanguageModelV3StreamPart>({
          start(controller) {
            controller.enqueue({ type: "stream-start", warnings: [] });
          },
          async cancel() {
            await new Promise((resolve) => nativeTimeout(resolve, 2));
            drained = true;
          },
        }),
      }))
      .mockImplementationOnce(async () => {
        expect(drained).toBe(true);
        return textStream("Recovered after idle");
      });
    state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
    try {
      const result = streamResponse({
        prompt: "synthetic idle probe",
        model: MODEL,
        silent: true,
      });
      const response = result.response;
      await drain(result);
      expect(await result.text).toBe("Recovered after idle");
      expect((await result.steps).at(-1)?.text).toBe("Recovered after idle");
      expect((await response).messages).toEqual([
        {
          role: "assistant",
          content: [
            expect.objectContaining({
              type: "text",
              text: "Recovered after idle",
            }),
          ],
        },
      ]);
      expect(doStream).toHaveBeenCalledTimes(2);
    } finally {
      timer.mockRestore();
    }
  });
});

describe("incomplete model stream recovery", () => {
  function incomplete() {
    return streamOf([
      {
        type: "error",
        error: Object.assign(new Error("Incomplete model stream"), {
          name: "IncompleteModelStreamError",
        }),
      },
    ]);
  }

  it("continues a serialized protocol failure with the same model and a distinct bounded retry reason", async () => {
    const { recorder, retries } = recordingRetries();
    const doStream = vi
      .fn()
      .mockResolvedValueOnce(incomplete())
      .mockImplementation(async () => textStream("Complete"));
    state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
    const result = streamResponse({
      prompt: "synthetic input",
      model: MODEL,
      silent: true,
      inferenceRecorder: recorder,
    });
    await drain(result);
    expect(await result.text).toBe("Complete");
    expect(doStream).toHaveBeenCalledTimes(2);
    expect(retries).toEqual([
      expect.objectContaining({
        authority: "stream-incomplete",
        count: 1,
        maxRetries: 3,
      }),
    ]);
  });

  it("stops after three incomplete-stream continuations", async () => {
    const { recorder, retries } = recordingRetries();
    const doStream = vi.fn(async () => incomplete());
    state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
    const result = streamResponse({
      prompt: "synthetic input",
      model: MODEL,
      silent: true,
      inferenceRecorder: recorder,
    });
    await expect(drain(result)).rejects.toMatchObject({
      name: "IncompleteModelStreamError",
    });
    expect(doStream).toHaveBeenCalledTimes(4);
    expect(retries.map(({ count }) => count)).toEqual([1, 2, 3]);
  });

  it("does not repeat a tool already dispatched in an incomplete standalone turn", async () => {
    const effect = vi.fn(async () => "done");
    const doStream = vi.fn(async () =>
      streamOf([
        {
          type: "tool-call",
          toolCallId: "effect",
          toolName: "effect",
          input: "{}",
        },
        {
          type: "error",
          error: Object.assign(new Error("Incomplete model stream"), {
            name: "IncompleteModelStreamError",
          }),
        },
      ]),
    );
    state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
    const result = streamResponse({
      prompt: "synthetic input",
      model: MODEL,
      silent: true,
      tools: { effect: { inputSchema: z.object({}), execute: effect } },
    });
    await expect(drain(result)).rejects.toMatchObject({
      name: "IncompleteModelStreamError",
    });
    expect(doStream).toHaveBeenCalledTimes(1);
    expect(effect).toHaveBeenCalledTimes(1);
  });
});

describe("model stream ending without a provider stop reason", () => {
  function endedWithoutStop(raw?: string): LanguageModelV3StreamResult {
    return streamOf([
      { type: "stream-start", warnings: [] },
      { type: "finish", finishReason: { unified: "other", raw }, usage },
    ]);
  }

  it("resumes the turn instead of ending it", async () => {
    const { recorder, retries } = recordingRetries();
    const getFinalResponseMessages = vi.fn(() => []);
    const doStream = vi
      .fn()
      .mockResolvedValueOnce(endedWithoutStop())
      .mockImplementation(async () => textStream("Complete"));
    state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
    const result = streamResponse({
      prompt: "synthetic input",
      model: MODEL,
      silent: true,
      inferenceRecorder: recorder,
      getFinalResponseMessages,
    });
    await drain(result);
    expect(await result.text).toBe("Complete");
    expect(doStream).toHaveBeenCalledTimes(2);
    expect(retries).toEqual([
      expect.objectContaining({ authority: "stream-incomplete", count: 1 }),
    ]);
    expect(getFinalResponseMessages).not.toHaveBeenCalledWith("other");
  });

  it("ends the turn when the provider reported its stop reason", async () => {
    const { recorder, retries } = recordingRetries();
    const getFinalResponseMessages = vi.fn(() => []);
    const doStream = vi.fn(async () => endedWithoutStop("malformed_tool_use"));
    state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
    const result = streamResponse({
      prompt: "synthetic input",
      model: MODEL,
      silent: true,
      inferenceRecorder: recorder,
      getFinalResponseMessages,
    });
    await drain(result);
    expect(doStream).toHaveBeenCalledTimes(1);
    expect(retries).toEqual([]);
    expect(getFinalResponseMessages).toHaveBeenCalledWith(
      "other",
      expect.objectContaining({ rawFinishReason: "malformed_tool_use" }),
    );
  });

  it("ends the turn as before once the resumes are spent", async () => {
    const { recorder, retries } = recordingRetries();
    const getFinalResponseMessages = vi.fn(() => []);
    const doStream = vi.fn(async () => endedWithoutStop());
    state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
    const result = streamResponse({
      prompt: "synthetic input",
      model: MODEL,
      silent: true,
      inferenceRecorder: recorder,
      getFinalResponseMessages,
    });
    await drain(result);
    expect(doStream).toHaveBeenCalledTimes(4);
    expect(retries).toEqual(
      [1, 2, 3].map((count) =>
        expect.objectContaining({ authority: "stream-incomplete", count }),
      ),
    );
    expect(getFinalResponseMessages).toHaveBeenCalledWith(
      "other",
      expect.objectContaining({ rawFinishReason: null }),
    );
  });
});

it.each([
  "abort",
  "provider-400",
] as const)("does not recover %s as an incomplete stream", async (scenario) => {
  const abort = new AbortController();
  const doStream = vi.fn(async () => {
    if (scenario === "abort") abort.abort(new Error("cancelled"));
    return streamOf([
      {
        type: "error",
        error:
          scenario === "abort"
            ? Object.assign(new Error("Incomplete stream"), {
                name: "IncompleteModelStreamError",
              })
            : Object.assign(new Error("provider validation failed"), {
                statusCode: 400,
                isRetryable: false,
              }),
      },
    ]);
  });
  state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
  const result = streamResponse({
    prompt: "synthetic input",
    model: MODEL,
    silent: true,
    abortSignal: abort.signal,
  });
  if (scenario === "abort") {
    await drain(result);
    expect(abort.signal.aborted).toBe(true);
  } else
    await expect(drain(result)).rejects.toThrow("provider validation failed");
  expect(doStream).toHaveBeenCalledTimes(1);
});

describe("source cancellation ownership", () => {
  it.each([
    "Error",
    "AbortError",
    "StreamIdleTimeoutError",
    "IncompleteModelStreamError",
  ])("does not resume after source cancellation rejects %s", async (name) => {
    const nativeTimeout = globalThis.setTimeout;
    const timer = vi
      .spyOn(globalThis, "setTimeout")
      .mockImplementation(((
        callback: (...args: unknown[]) => void,
        delay?: number,
        ...args: unknown[]
      ) =>
        nativeTimeout(
          callback,
          delay === 300_000 ? 20 : delay,
          ...args,
        )) as typeof setTimeout);
    const failure = Object.assign(new Error("source cancellation failed"), {
      name,
    });
    const cancel = vi.fn(async () => {
      throw failure;
    });
    const doStream = vi.fn(async () => ({
      stream: new ReadableStream<LanguageModelV3StreamPart>({
        start(controller) {
          controller.enqueue({ type: "stream-start", warnings: [] });
        },
        cancel,
      }),
    }));
    state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
    try {
      await expect(
        drain(
          streamResponse({
            prompt: "synthetic cancellation",
            model: MODEL,
            silent: true,
          }),
        ),
      ).rejects.toMatchObject({
        name: "ModelStreamDrainError",
        cause: failure,
      });
      expect(cancel).toHaveBeenCalledTimes(1);
      expect(doStream).toHaveBeenCalledTimes(1);
    } finally {
      timer.mockRestore();
    }
  });

  it("resumes after acquisition has rejected on abort without an acquired source", async () => {
    const nativeTimeout = globalThis.setTimeout;
    const timer = vi
      .spyOn(globalThis, "setTimeout")
      .mockImplementation(((
        callback: (...args: unknown[]) => void,
        delay?: number,
        ...args: unknown[]
      ) =>
        nativeTimeout(
          callback,
          delay === 300_000 ? 20 : delay,
          ...args,
        )) as typeof setTimeout);
    const failure = Object.assign(new Error("acquisition aborted"), {
      name: "AbortError",
    });
    const doStream = vi
      .fn()
      .mockImplementationOnce(
        ({ abortSignal }: { abortSignal: AbortSignal }) =>
          new Promise((_, reject) =>
            abortSignal.addEventListener("abort", () => reject(failure), {
              once: true,
            }),
          ),
      )
      .mockImplementationOnce(async () =>
        textStream("Acquired after recovery"),
      );
    state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
    try {
      const result = streamResponse({
        prompt: "synthetic acquisition",
        model: MODEL,
        silent: true,
      });
      await drain(result);
      expect(await result.text).toBe("Acquired after recovery");
      expect(doStream).toHaveBeenCalledTimes(2);
    } finally {
      timer.mockRestore();
    }
  });

  it("recovers an already-errored source without mistaking its stored error for cancellation failure", async () => {
    const failure = Object.assign(new Error("recorded incomplete stream"), {
      name: "IncompleteModelStreamError",
    });
    const cancel = vi.fn();
    const doStream = vi
      .fn()
      .mockImplementationOnce(async () => ({
        stream: new ReadableStream<LanguageModelV3StreamPart>({
          start(controller) {
            controller.error(failure);
          },
          cancel,
        }),
      }))
      .mockImplementationOnce(async () =>
        textStream("Recovered recorded stream"),
      );
    state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
    const result = streamResponse({
      prompt: "synthetic recorded stream",
      model: MODEL,
      silent: true,
    });
    await drain(result);
    expect(await result.text).toBe("Recovered recorded stream");
    expect(cancel).not.toHaveBeenCalled();
    expect(doStream).toHaveBeenCalledTimes(2);
  });
});

it.each([
  "close",
  "error",
] as const)("joins source cancellation before an abort listener can %s its readable", async (onAbort) => {
  const nativeTimeout = globalThis.setTimeout;
  const timer = vi
    .spyOn(globalThis, "setTimeout")
    .mockImplementation(((
      callback: (...args: unknown[]) => void,
      delay?: number,
      ...args: unknown[]
    ) =>
      nativeTimeout(
        callback,
        delay === 300_000 ? 20 : delay,
        ...args,
      )) as typeof setTimeout);
  const entered = Promise.withResolvers<void>();
  const cleanup = Promise.withResolvers<void>();
  let cancelStarted = false;
  let signal: AbortSignal | undefined;
  const doStream = vi
    .fn()
    .mockImplementationOnce(
      async ({ abortSignal }: { abortSignal: AbortSignal }) => {
        signal = abortSignal;
        return {
          stream: new ReadableStream<LanguageModelV3StreamPart>({
            start(controller) {
              controller.enqueue({ type: "stream-start", warnings: [] });
              abortSignal.addEventListener(
                "abort",
                () => {
                  if (!cancelStarted) {
                    if (onAbort === "close") controller.close();
                    else
                      controller.error(
                        new DOMException("source aborted", "AbortError"),
                      );
                  }
                  entered.resolve();
                },
                { once: true },
              );
            },
            async cancel() {
              cancelStarted = true;
              await cleanup.promise;
            },
          }),
        };
      },
    )
    .mockImplementationOnce(async () =>
      textStream("Recovered after producer cleanup"),
    );
  state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
  let settled = false;
  const run = drain(
    streamResponse({
      prompt: "synthetic abort ordering",
      model: MODEL,
      silent: true,
    }),
  ).finally(() => {
    settled = true;
  });
  try {
    await entered.promise;
    await new Promise((resolve) => nativeTimeout(resolve, 30));
    expect(signal?.aborted).toBe(true);
    expect(cancelStarted).toBe(true);
    expect(doStream).toHaveBeenCalledTimes(1);
    expect(settled).toBe(false);
    cleanup.resolve();
    await run;
    expect(doStream).toHaveBeenCalledTimes(2);
  } finally {
    cleanup.resolve();
    await run.catch(() => {});
    timer.mockRestore();
  }
});

it("recovers from InferenceBodyStallError via reader rejection mid-stream", async () => {
  const stall = Object.assign(
    new Error(
      "Inference response body stalled: no bytes for 240000ms (half-open stream)",
    ),
    { name: "InferenceBodyStallError" },
  );
  const doStream = vi
    .fn()
    .mockImplementationOnce(async () => ({
      stream: new ReadableStream<LanguageModelV3StreamPart>({
        start(controller) {
          controller.enqueue({ type: "stream-start", warnings: [] });
          controller.enqueue({ type: "text-start", id: "t0" });
          controller.enqueue({
            type: "text-delta",
            id: "t0",
            delta: "partial",
          });
          controller.error(stall);
        },
      }),
    }))
    .mockImplementationOnce(async () => ({
      stream: new ReadableStream<LanguageModelV3StreamPart>({
        start(controller) {
          controller.enqueue({ type: "stream-start", warnings: [] });
          controller.error(new Error("stream read failed", { cause: stall }));
        },
      }),
    }))
    .mockImplementationOnce(async () =>
      textStream("Recovered after body stall"),
    );
  state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
  const chunks: string[] = [];
  const res = streamResponse({
    prompt: "body stall recovery",
    model: MODEL,
    silent: true,
  });
  for await (const part of res.fullStream) {
    if (part.type === "text-delta") chunks.push(part.text);
  }
  expect(doStream).toHaveBeenCalledTimes(3);
  expect(chunks.join("")).toContain("Recovered after body stall");
});

it("does not retry a stalled 401 APICallError with InferenceBodyStallError cause", async () => {
  const stall = Object.assign(
    new Error(
      "Inference response body stalled: no bytes for 240000ms (half-open stream)",
    ),
    { name: "InferenceBodyStallError" },
  );
  const err401 = new APICallError({
    message: "Concentrate request failed with HTTP 401",
    url: "https://api.concentrate.ai/v1/responses",
    requestBodyValues: undefined,
    statusCode: 401,
    isRetryable: false,
    cause: stall,
  });
  const doStream = vi.fn().mockRejectedValue(err401);
  state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
  await expect(
    drain(
      streamResponse({
        prompt: "stalled 401",
        model: MODEL,
        silent: true,
      }),
    ),
  ).rejects.toThrow("HTTP 401");
  expect(doStream).toHaveBeenCalledTimes(1);
});

it.each([
  503, 429,
])("does not retry a RetryError whose lastError is a terminal 401 after %d", async (firstStatus) => {
  const stall = Object.assign(
    new Error(
      "Inference response body stalled: no bytes for 240000ms (half-open stream)",
    ),
    { name: "InferenceBodyStallError" },
  );
  const firstErr = new APICallError({
    message: `Concentrate request failed with HTTP ${firstStatus}`,
    url: "https://api.concentrate.ai/v1/responses",
    requestBodyValues: undefined,
    statusCode: firstStatus,
    isRetryable: true,
    cause: stall,
  });
  const terminal401 = new APICallError({
    message: "Concentrate request failed with HTTP 401",
    url: "https://api.concentrate.ai/v1/responses",
    requestBodyValues: undefined,
    statusCode: 401,
    isRetryable: false,
    cause: stall,
  });
  const retryErr = new RetryError({
    message: "Failed after 2 attempts",
    reason: "errorNotRetryable",
    errors: [firstErr, terminal401],
  });
  const doStream = vi.fn().mockRejectedValue(retryErr);
  state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
  await expect(
    drain(
      streamResponse({
        prompt: "retryable then terminal 401",
        model: MODEL,
        silent: true,
      }),
    ),
  ).rejects.toThrow("Failed after 2 attempts");
  expect(doStream).toHaveBeenCalledTimes(1);
});

it.each([
  401, 402,
])("does not retry a stalled Pensar Gateway %d error carrying statusCode", async (status) => {
  const stall = Object.assign(
    new Error(
      "Inference response body stalled: no bytes for 240000ms (half-open stream)",
    ),
    { name: "InferenceBodyStallError" },
  );
  const gatewayErr = Object.assign(
    new Error(
      status === 402
        ? "Insufficient Pensar credits: . Top up at https://console.pensar.dev"
        : `Pensar streaming error (${status}): `,
      { cause: stall },
    ),
    { statusCode: status },
  );
  const doStream = vi.fn().mockRejectedValue(gatewayErr);
  state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
  await expect(
    drain(
      streamResponse({
        prompt: `stalled gateway ${status}`,
        model: MODEL,
        silent: true,
      }),
    ),
  ).rejects.toThrow();
  expect(doStream).toHaveBeenCalledTimes(1);
});

it.each([
  503, 429,
])("stops after two requests when stalled Concentrate HTTP %i is followed by a stalled 401", async (status) => {
  vi.useFakeTimers();
  const cancel = vi.fn();
  const stalled = (status: number) =>
    new Response(
      new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new TextEncoder().encode('{"error":'));
        },
        cancel,
      }),
      { status },
    );
  const fetchMock = vi
    .fn()
    .mockImplementationOnce(async () => stalled(status))
    .mockImplementationOnce(async () => stalled(401))
    .mockRejectedValue(new Error("unexpected third request"));
  state.model = createConcentrateModel("concentrate:glm-5.3", {
    apiKey: "test-key",
    fetch: fetchMock,
  });
  const { recorder, retries } = recordingRetries();
  const result = drain(
    streamResponse({
      prompt: "p",
      model: MODEL,
      silent: true,
      inferenceRecorder: recorder,
    }),
  );
  const rejected = expect(result).rejects.toMatchObject({
    lastError: { statusCode: 401, isRetryable: false },
  });
  await vi.advanceTimersByTimeAsync(20_000);
  await rejected;

  expect(fetchMock).toHaveBeenCalledTimes(2);
  expect(cancel).toHaveBeenCalledTimes(2);
  expect(retries).toEqual([]);
});

it("stops after a stalled Gateway 503 followed by a stalled 401", async () => {
  vi.useFakeTimers();
  const cancel = vi.fn();
  const stalledResponse = (status: number) =>
    new Response(new ReadableStream<Uint8Array>({ cancel }), { status });
  const fetchMock = vi
    .spyOn(globalThis, "fetch")
    .mockResolvedValueOnce(stalledResponse(503))
    .mockResolvedValueOnce(stalledResponse(401))
    .mockRejectedValue(new Error("unexpected third request"));
  state.model = createPensarModel(MODEL, {
    apiKey: "test-key",
    baseUrl: "https://gateway.example.test",
  });
  const rejected = expect(
    drain(streamResponse({ prompt: "p", model: MODEL, silent: true })),
  ).rejects.toMatchObject({
    statusCode: 401,
    cause: { message: "Error response body read timed out" },
  });

  await vi.advanceTimersByTimeAsync(20_000);
  await rejected;
  expect(fetchMock).toHaveBeenCalledTimes(2);
  expect(cancel).toHaveBeenCalledTimes(2);
});

it.each([
  429, 503,
])("retries a stalled Pensar Gateway %d error carrying statusCode", async (status) => {
  const stall = Object.assign(
    new Error(
      "Inference response body stalled: no bytes for 240000ms (half-open stream)",
    ),
    { name: "InferenceBodyStallError" },
  );
  const gatewayErr = Object.assign(
    new Error(`Pensar streaming error (${status}): `, { cause: stall }),
    { statusCode: status },
  );
  const doStream = vi
    .fn()
    .mockRejectedValueOnce(gatewayErr)
    .mockImplementationOnce(async () =>
      textStream(`Recovered after gateway ${status}`),
    );
  state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
  await drain(
    streamResponse({
      prompt: `stalled gateway ${status}`,
      model: MODEL,
      silent: true,
    }),
  );
  expect(doStream).toHaveBeenCalledTimes(2);
});

it("aborts during rate-limit retry backoff without starting another provider call", async () => {
  const controller = new AbortController();
  const gatewayErr = Object.assign(
    new Error("Pensar streaming error (503): "),
    {
      statusCode: 503,
    },
  );
  const doStream = vi.fn().mockImplementation(async () => {
    controller.abort(new DOMException("cancelled", "AbortError"));
    throw gatewayErr;
  });
  state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
  await drain(
    streamResponse({
      prompt: "abort during backoff",
      model: MODEL,
      silent: true,
      abortSignal: controller.signal,
    }),
  );
  expect(doStream).toHaveBeenCalledTimes(1);
});

it("does not retry a failed host continuation from its parent's earlier history", async () => {
  const effect = vi.fn(async () => "written");
  const failure = Object.assign(new Error("Incomplete model stream"), {
    name: "IncompleteModelStreamError",
  });
  const doStream = vi
    .fn()
    .mockResolvedValueOnce(textStream("Candidate"))
    .mockResolvedValueOnce(
      streamOf([
        {
          type: "tool-call",
          toolCallId: "revision-write",
          toolName: "effect",
          input: "{}",
        },
        { type: "error", error: failure },
      ]),
    )
    .mockImplementation(async () => textStream("Incorrect parent retry"));
  state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
  const getTurnContinuation = vi
    .fn<
      NonNullable<Parameters<typeof streamResponse>[0]["getTurnContinuation"]>
    >()
    .mockResolvedValueOnce({
      action: "continue",
      messages: [{ role: "user", content: "Revise the original answer" }],
    })
    .mockResolvedValue(undefined);
  const result = streamResponse({
    prompt: "synthetic input",
    model: MODEL,
    silent: true,
    getTurnContinuation,
    tools: { effect: { inputSchema: z.object({}), execute: effect } },
  });
  await expect(drain(result)).rejects.toBe(failure);
  expect(doStream).toHaveBeenCalledTimes(2);
  expect(effect).toHaveBeenCalledTimes(1);
  expect(getTurnContinuation).toHaveBeenCalledTimes(1);
});

it("retries a cut-off step on the last allowed step of a restart-spanning stream", async () => {
  const doStream = vi
    .fn()
    .mockResolvedValueOnce(
      streamOf([
        { type: "text-start", id: "t0" },
        { type: "text-delta", id: "t0", delta: "partial" },
        { type: "text-end", id: "t0" },
        {
          type: "finish",
          finishReason: { unified: "other", raw: undefined },
          usage,
        },
      ]),
    )
    .mockResolvedValueOnce(textStream("finished"));
  state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });

  const stream = streamResponse({
    prompt: "p",
    model: MODEL,
    harness: "general",
    stopWhen: stepCountIs(1),
    silent: true,
  });

  await drain(stream);
  expect(doStream).toHaveBeenCalledTimes(2);
  expect(await stream.text).toBe("finished");
  const steps = await stream.steps;
  expect(steps).toHaveLength(1);
  expect(steps[0]?.text).toBe("finished");
});
