import type {
  LanguageModelV3Prompt,
  LanguageModelV3StreamPart,
  LanguageModelV3StreamResult,
} from "@ai-sdk/provider";
import {
  APICallError,
  type ModelMessage,
  RetryError,
  simulateReadableStream,
  stepCountIs,
} from "ai";
import { MockLanguageModelV3 } from "ai/test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { setLogSink } from "../logger/structured";
import { createRunInferenceRecorder } from "../runtime/runInference";
import type { RunModelStore } from "../runtime/runModelStore";
import type { ModelRetryDecision } from "./inference-attempt";

const models = new Map<string, MockLanguageModelV3>();
vi.mock("./utils", async () => ({
  ...(await vi.importActual<typeof import("./utils")>("./utils")),
  getProviderModel: (id: string) => models.get(id),
}));
vi.mock("node:timers/promises", async () => ({
  ...(await vi.importActual<typeof import("node:timers/promises")>(
    "node:timers/promises",
  )),
  setTimeout: async () => undefined,
}));
const { generateObjectResponse, streamResponse } = await import("./ai");

const GLM = "global.zai.glm-5.4";
const OPUS = "global.anthropic.claude-opus-4-6-v1";
const usage = {
  inputTokens: { total: 100, noCache: 100, cacheRead: 0, cacheWrite: 0 },
  outputTokens: { total: 10, text: 10, reasoning: undefined },
};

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
      runId: "run_model_fallback",
      executionAttemptId: "exec_00000000-0000-4000-8000-000000000003",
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

function probeCall(): LanguageModelV3StreamResult {
  return streamOf([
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

function apiError(statusCode: number) {
  return new APICallError({
    message: `provider returned ${statusCode}`,
    url: "https://example.test",
    requestBodyValues: {},
    statusCode,
    isRetryable: false,
  });
}

function failingWith(error: unknown): LanguageModelV3StreamResult {
  return streamOf([
    { type: "stream-start", warnings: [] },
    { type: "error", error },
  ]);
}

function failing(statusCode: number): LanguageModelV3StreamResult {
  return failingWith(apiError(statusCode));
}

const contextTooLong = () =>
  new APICallError({
    message: "prompt is too long: 300000 tokens > 200000 maximum",
    url: "https://example.test",
    requestBodyValues: {},
    statusCode: 400,
    isRetryable: false,
  });

function mockModel(id: string, doStream: () => Promise<unknown>) {
  const model = new MockLanguageModelV3({
    modelId: id,
    doStream: doStream as never,
  });
  models.set(id, model);
  return model;
}

async function drain(stream: { fullStream: AsyncIterable<unknown> }) {
  for await (const _part of stream.fullStream) {
    /* consume */
  }
}

const probeTool = {
  probe: {
    inputSchema: z.object({ target: z.string() }),
    execute: async () => "probed",
  },
};

let logLines: Record<string, unknown>[] = [];
const fallbackWarnings = () =>
  logLines.filter(
    (line) =>
      line.msg === "Model rate limited; switching to its fallback model",
  );

beforeEach(() => {
  models.clear();
  logLines = [];
  vi.stubEnv("PENSAR_LOG_FORMAT", "json");
  setLogSink((line) => logLines.push(JSON.parse(line)));
});

afterEach(() => {
  setLogSink(null);
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("streamResponse fallback model", () => {
  it("switches to the fallback after two rate-limit retries on the primary", async () => {
    const { recorder, retries } = recordingRetries();
    const primary = vi.fn(async () => failing(429));
    const fallback = vi.fn(async () => textStream("served"));
    mockModel(GLM, primary);
    mockModel(OPUS, fallback);
    const served: string[] = [];

    await drain(
      streamResponse({
        prompt: "p",
        model: GLM,
        fallbackModel: OPUS,
        sessionId: "ses_fallback",
        silent: true,
        inferenceRecorder: recorder,
        usageRecorder: async (model) => {
          served.push(model);
        },
      }),
    );

    expect(primary).toHaveBeenCalledTimes(3);
    expect(fallback).toHaveBeenCalledTimes(1);
    expect(
      retries.map(({ count, delayMs, fallbackModel }) => ({
        count,
        switched: fallbackModel,
        waited: delayMs > 0,
      })),
    ).toEqual([
      { count: 1, switched: undefined, waited: true },
      { count: 2, switched: undefined, waited: true },
      { count: 3, switched: OPUS, waited: false },
    ]);
    expect(served).toEqual([OPUS]);
    expect(fallbackWarnings()).toEqual([
      expect.objectContaining({
        level: "WARN",
        sessionId: "ses_fallback",
        primaryModel: GLM,
        fallbackModel: OPUS,
        status: 429,
      }),
    ]);
  });

  it.each([503, 529])("switches on a %i overload", async (status) => {
    const { recorder } = recordingRetries();
    const primary = vi.fn(async () => failing(status));
    const fallback = vi.fn(async () => textStream("served"));
    mockModel(GLM, primary);
    mockModel(OPUS, fallback);

    await drain(
      streamResponse({
        prompt: "p",
        model: GLM,
        fallbackModel: OPUS,
        silent: true,
        inferenceRecorder: recorder,
      }),
    );

    expect(primary).toHaveBeenCalledTimes(3);
    expect(fallback).toHaveBeenCalledTimes(1);
  });

  it.each([
    400, 401, 403,
  ])("fails a %i as today without switching", async (status) => {
    const { recorder } = recordingRetries();
    const primary = vi.fn(async () => failing(status));
    const fallback = vi.fn(async () => textStream("served"));
    mockModel(GLM, primary);
    mockModel(OPUS, fallback);

    await expect(
      drain(
        streamResponse({
          prompt: "p",
          model: GLM,
          fallbackModel: OPUS,
          silent: true,
          inferenceRecorder: recorder,
        }),
      ),
    ).rejects.toThrow(`provider returned ${status}`);

    expect(primary).toHaveBeenCalledTimes(1);
    expect(fallback).not.toHaveBeenCalled();
    expect(fallbackWarnings()).toEqual([]);
  });

  it("fails as today when a retried call ends in a 403 after a 429", async () => {
    const { recorder } = recordingRetries();
    const primary = vi.fn(async () =>
      failingWith(
        new RetryError({
          message: "Failed after 2 attempts.",
          reason: "maxRetriesExceeded",
          errors: [
            apiError(429),
            Object.assign(new Error("not authorized"), {
              name: "AccessDeniedException",
              $metadata: { httpStatusCode: 403 },
            }),
          ],
        }),
      ),
    );
    const fallback = vi.fn(async () => textStream("served"));
    mockModel(GLM, primary);
    mockModel(OPUS, fallback);

    await expect(
      drain(
        streamResponse({
          prompt: "p",
          model: GLM,
          fallbackModel: OPUS,
          silent: true,
          inferenceRecorder: recorder,
        }),
      ),
    ).rejects.toThrow("Failed after 2 attempts.");

    expect(primary).toHaveBeenCalledTimes(1);
    expect(fallback).not.toHaveBeenCalled();
  });

  it.each([
    "low",
    "high",
    "max",
  ] as const)("keeps the primary's legacy %s effort on the fallback", async (effort) => {
    const { recorder } = recordingRetries();
    const fallbackOptions: unknown[] = [];
    mockModel(GLM, async () => failing(429));
    mockModel(OPUS, async (...args: unknown[]) => {
      fallbackOptions.push(
        (args[0] as { providerOptions?: unknown }).providerOptions,
      );
      return textStream("served");
    });

    await drain(
      streamResponse({
        prompt: "p",
        model: GLM,
        fallbackModel: OPUS,
        openAIReasoningEffort: effort,
        silent: true,
        inferenceRecorder: recorder,
      }),
    );

    expect(fallbackOptions).toEqual([
      expect.objectContaining({
        bedrock: expect.objectContaining({
          reasoningConfig: expect.objectContaining({
            maxReasoningEffort: effort,
          }),
        }),
      }),
    ]);
  });

  it("switches when the context summary stays rate limited", async () => {
    const { recorder, retries } = recordingRetries();
    const isSummary = (args: unknown[]) =>
      JSON.stringify((args[0] as { prompt: unknown }).prompt).includes(
        "Compact this conversation",
      );
    const primary = vi.fn(async (...args: unknown[]) =>
      isSummary(args) ? failing(429) : failingWith(contextTooLong()),
    );
    const fallback = vi.fn(async () => textStream("served"));
    mockModel(GLM, primary);
    mockModel(OPUS, fallback);

    await drain(
      streamResponse({
        prompt: "continue",
        messages: [
          { role: "user", content: "start" },
          { role: "assistant", content: "noted" },
          { role: "user", content: "continue" },
        ],
        model: GLM,
        fallbackModel: OPUS,
        silent: true,
        inferenceRecorder: recorder,
      }),
    );

    expect(primary.mock.calls.filter(isSummary)).toHaveLength(3);
    expect(fallback).toHaveBeenCalled();
    expect(
      retries
        .filter((r) => r.authority === "stream-rate-limit")
        .map((r) => r.fallbackModel),
    ).toEqual([undefined, undefined, OPUS]);
    expect(fallbackWarnings()).toHaveLength(1);
  });

  it("keeps the user's request when a throttled summary after a tool step moves to the fallback", async () => {
    const { recorder } = recordingRetries();
    const isSummary = (args: unknown[]) =>
      JSON.stringify((args[0] as { prompt: unknown }).prompt).includes(
        "Compact this conversation",
      );
    let mainCalls = 0;
    mockModel(GLM, async (...args: unknown[]) => {
      if (isSummary(args)) return failing(429);
      return ++mainCalls === 1 ? probeCall() : failingWith(contextTooLong());
    });
    const fallbackPrompts: string[] = [];
    mockModel(OPUS, async (...args: unknown[]) => {
      fallbackPrompts.push(
        JSON.stringify((args[0] as { prompt: unknown }).prompt),
      );
      return textStream("served");
    });

    await drain(
      streamResponse({
        prompt: "map the login flow",
        model: GLM,
        fallbackModel: OPUS,
        silent: true,
        inferenceRecorder: recorder,
        stopWhen: stepCountIs(5),
        tools: probeTool,
      }),
    );

    expect(fallbackPrompts[0]).toContain("map the login flow");
  });

  it("fails a throttled summary as today when no fallback is configured", async () => {
    const { recorder } = recordingRetries();
    const isSummary = (args: unknown[]) =>
      JSON.stringify((args[0] as { prompt: unknown }).prompt).includes(
        "Compact this conversation",
      );
    const primary = vi.fn(async (...args: unknown[]) =>
      isSummary(args) ? failing(429) : failingWith(contextTooLong()),
    );
    mockModel(GLM, primary);

    await expect(
      drain(
        streamResponse({
          prompt: "continue",
          messages: [
            { role: "user", content: "start" },
            { role: "assistant", content: "noted" },
            { role: "user", content: "continue" },
          ],
          model: GLM,
          silent: true,
          inferenceRecorder: recorder,
        }),
      ),
    ).rejects.toThrow("provider returned 429");

    expect(primary.mock.calls.filter(isSummary)).toHaveLength(1);
  });

  it("stays on the fallback for the rest of the stream", async () => {
    const { recorder } = recordingRetries();
    const primary = vi.fn(async () => failing(429));
    const fallback = vi
      .fn()
      .mockImplementationOnce(async () => probeCall())
      .mockImplementationOnce(async () => failing(429))
      .mockImplementationOnce(async () => failing(429))
      .mockImplementationOnce(async () => failing(429))
      .mockImplementationOnce(async () => textStream("done"));
    mockModel(GLM, primary);
    mockModel(OPUS, fallback);
    const served: string[] = [];

    await drain(
      streamResponse({
        prompt: "p",
        model: GLM,
        fallbackModel: OPUS,
        silent: true,
        inferenceRecorder: recorder,
        stopWhen: stepCountIs(5),
        tools: probeTool,
        usageRecorder: async (model) => {
          served.push(model);
        },
      }),
    );

    expect(primary).toHaveBeenCalledTimes(3);
    expect(fallback).toHaveBeenCalledTimes(5);
    expect(served).toEqual([OPUS, OPUS]);
    expect(fallbackWarnings()).toHaveLength(1);
  });

  it("backs off on a throttled fallback and then fails, with no second switch", async () => {
    const { recorder, retries } = recordingRetries();
    const primary = vi.fn(async () => failing(429));
    const fallback = vi.fn(async () => failing(429));
    mockModel(GLM, primary);
    mockModel(OPUS, fallback);

    await expect(
      drain(
        streamResponse({
          prompt: "p",
          model: GLM,
          fallbackModel: OPUS,
          silent: true,
          inferenceRecorder: recorder,
        }),
      ),
    ).rejects.toThrow("provider returned 429");

    expect(primary).toHaveBeenCalledTimes(3);
    expect(fallback).toHaveBeenCalledTimes(21);
    expect(retries.map((r) => r.count)).toEqual([
      1,
      2,
      3,
      ...Array.from({ length: 20 }, (_, i) => i + 1),
    ]);
    expect(fallbackWarnings()).toHaveLength(1);
  });

  it("retries the same model when the fallback is the primary", async () => {
    const { recorder } = recordingRetries();
    const doStream = vi
      .fn()
      .mockImplementationOnce(async () => failing(429))
      .mockImplementationOnce(async () => failing(429))
      .mockImplementationOnce(async () => failing(429))
      .mockImplementationOnce(async () => textStream("served"));
    mockModel(OPUS, doStream);

    await drain(
      streamResponse({
        prompt: "p",
        model: OPUS,
        fallbackModel: OPUS,
        silent: true,
        inferenceRecorder: recorder,
      }),
    );

    expect(doStream).toHaveBeenCalledTimes(4);
    expect(fallbackWarnings()).toHaveLength(1);
  });

  it("keeps retrying the primary alone when no fallback is configured", async () => {
    const { recorder, retries } = recordingRetries();
    const doStream = vi.fn(async () => failing(429));
    mockModel(GLM, doStream);

    await expect(
      drain(
        streamResponse({
          prompt: "p",
          model: GLM,
          silent: true,
          inferenceRecorder: recorder,
        }),
      ),
    ).rejects.toThrow("provider returned 429");

    expect(doStream).toHaveBeenCalledTimes(21);
    expect(retries.every((r) => r.fallbackModel === undefined)).toBe(true);
    expect(fallbackWarnings()).toEqual([]);
  });

  it("does not switch again when a continuation's fallback is exhausted", async () => {
    const { recorder } = recordingRetries();
    const primary = vi
      .fn()
      .mockImplementationOnce(async () => textStream("first turn"))
      .mockImplementation(async () => failing(429));
    const fallback = vi.fn(async () => failing(429));
    mockModel(GLM, primary);
    mockModel(OPUS, fallback);
    let queued = true;

    await expect(
      drain(
        streamResponse({
          prompt: "p",
          model: GLM,
          fallbackModel: OPUS,
          silent: true,
          inferenceRecorder: recorder,
          getPendingMessages: async (wait) => {
            if (!wait || !queued) return [];
            queued = false;
            return [{ role: "user", content: "queued" }];
          },
        }),
      ),
    ).rejects.toThrow("provider returned 429");

    expect(primary).toHaveBeenCalledTimes(4);
    expect(fallback).toHaveBeenCalledTimes(21);
    expect(fallbackWarnings()).toHaveLength(1);
  });

  it("sends another model no cache points or system message built for the primary", async () => {
    const { recorder } = recordingRetries();
    const prompts: LanguageModelV3Prompt[] = [];
    mockModel(OPUS, async () => failing(429));
    mockModel(GLM, async (...args: unknown[]) => {
      prompts.push((args[0] as { prompt: LanguageModelV3Prompt }).prompt);
      return textStream("served");
    });

    await drain(
      streamResponse({
        prompt: "continue",
        system: "You are a tester.",
        messages: [
          { role: "user", content: "start" },
          { role: "assistant", content: "noted" },
          { role: "user", content: "continue" },
        ],
        model: OPUS,
        fallbackModel: GLM,
        silent: true,
        inferenceRecorder: recorder,
      }),
    );

    const [prompt] = prompts;
    expect(prompts).toHaveLength(1);
    expect(JSON.stringify(prompt)).not.toContain("cachePoint");
    expect(prompt?.filter((message) => message.role === "system")).toEqual([
      expect.objectContaining({ content: "You are a tester." }),
    ]);
  });

  describe("earlier reasoning", () => {
    const history: ModelMessage[] = [
      { role: "user", content: "start" },
      {
        role: "assistant",
        content: [
          { type: "reasoning", text: "primary thoughts" },
          { type: "text", text: "noted" },
        ],
      },
      { role: "user", content: "continue" },
    ];
    const reasoningIn = (prompt: LanguageModelV3Prompt) =>
      prompt.flatMap((message) =>
        message.role === "assistant"
          ? message.content.filter((part) => part.type === "reasoning")
          : [],
      );

    async function promptSeenByFallback(primaryId: string, fallbackId: string) {
      const { recorder } = recordingRetries();
      const prompts: LanguageModelV3Prompt[] = [];
      const fallback = vi.fn(
        async ({ prompt }: { prompt: LanguageModelV3Prompt }) => {
          prompts.push(prompt);
          return textStream("served");
        },
      );
      if (primaryId === fallbackId) {
        const calls = { n: 0 };
        mockModel(primaryId, async (...args: unknown[]) =>
          ++calls.n <= 3
            ? failing(429)
            : fallback(...(args as [{ prompt: LanguageModelV3Prompt }])),
        );
      } else {
        mockModel(primaryId, async () => failing(429));
        mockModel(fallbackId, fallback as never);
      }

      await drain(
        streamResponse({
          prompt: "continue",
          messages: history,
          model: primaryId,
          fallbackModel: fallbackId,
          silent: true,
          inferenceRecorder: recorder,
        }),
      );
      const [prompt, ...more] = prompts;
      expect(prompt).toBeDefined();
      expect(more).toEqual([]);
      return prompt ?? [];
    }

    it("are dropped before the first call to another model", async () => {
      const prompt = await promptSeenByFallback(GLM, OPUS);
      expect(reasoningIn(prompt)).toEqual([]);
      expect(JSON.stringify(prompt)).toContain("noted");
    });

    it("are kept when the fallback is the same model", async () => {
      const prompt = await promptSeenByFallback(OPUS, OPUS);
      expect(reasoningIn(prompt)).toHaveLength(1);
    });
  });
});

describe("generateObjectResponse fallback model", () => {
  const schema = z.object({ ok: z.boolean() });

  function objectModel(id: string, outcomes: Array<number | "ok">) {
    const doGenerate = vi.fn(async () => {
      const next = outcomes.shift() ?? "ok";
      if (next !== "ok") throw apiError(next);
      return {
        content: [
          { type: "text" as const, text: JSON.stringify({ ok: true }) },
        ],
        finishReason: { unified: "stop" as const, raw: "stop" },
        usage,
        warnings: [],
      };
    });
    models.set(id, new MockLanguageModelV3({ modelId: id, doGenerate }));
    return doGenerate;
  }

  it("switches after two rate-limit retries and records usage against the fallback", async () => {
    const { recorder, retries } = recordingRetries();
    const primary = objectModel(GLM, [429, 429, 429, 429]);
    const fallback = objectModel(OPUS, ["ok"]);
    const served: string[] = [];

    await expect(
      generateObjectResponse({
        model: GLM,
        fallbackModel: OPUS,
        reasoning: "xhigh",
        schema,
        prompt: "p",
        inferenceRecorder: recorder,
        usageRecorder: async (model) => {
          served.push(model);
        },
      }),
    ).resolves.toEqual({ ok: true });

    expect(primary).toHaveBeenCalledTimes(3);
    expect(fallback).toHaveBeenCalledTimes(1);
    expect(retries.map((r) => [r.count, r.fallbackModel])).toEqual([
      [1, undefined],
      [2, undefined],
      [3, OPUS],
    ]);
    expect(served).toEqual([OPUS]);
    expect(fallbackWarnings()).toHaveLength(1);
  });

  it("backs off on a throttled fallback and then fails", async () => {
    const { recorder } = recordingRetries();
    const primary = objectModel(GLM, Array(3).fill(429));
    const fallback = objectModel(OPUS, Array(20).fill(429));

    await expect(
      generateObjectResponse({
        model: GLM,
        fallbackModel: OPUS,
        schema,
        prompt: "p",
        inferenceRecorder: recorder,
      }),
    ).rejects.toThrow("provider returned 429");

    expect(primary).toHaveBeenCalledTimes(3);
    expect(fallback).toHaveBeenCalledTimes(9);
  });

  it.each([
    400, 401,
  ])("fails a %i as today without switching", async (status) => {
    const { recorder } = recordingRetries();
    const primary = objectModel(GLM, [status]);
    const fallback = objectModel(OPUS, ["ok"]);

    await expect(
      generateObjectResponse({
        model: GLM,
        fallbackModel: OPUS,
        schema,
        prompt: "p",
        inferenceRecorder: recorder,
      }),
    ).rejects.toThrow(`provider returned ${status}`);

    expect(primary).toHaveBeenCalledTimes(1);
    expect(fallback).not.toHaveBeenCalled();
  });

  it("fails a context-length error as today without switching", async () => {
    const { recorder } = recordingRetries();
    const primary = vi.fn(async () => {
      throw new APICallError({
        message: "prompt is too long: 300000 tokens > 200000 maximum",
        url: "https://example.test",
        requestBodyValues: {},
        statusCode: 400,
        isRetryable: false,
      });
    });
    models.set(
      GLM,
      new MockLanguageModelV3({ modelId: GLM, doGenerate: primary }),
    );
    const fallback = objectModel(OPUS, ["ok"]);

    await expect(
      generateObjectResponse({
        model: GLM,
        fallbackModel: OPUS,
        schema,
        prompt: "p",
        inferenceRecorder: recorder,
      }),
    ).rejects.toThrow("Prompt exceeds model context window");

    expect(primary).toHaveBeenCalledTimes(1);
    expect(fallback).not.toHaveBeenCalled();
  });
});
