import {
  type LanguageModel,
  type LanguageModelMiddleware,
  type LanguageModelUsage,
  NoObjectGeneratedError,
  type StreamTextOnStepFinishCallback,
  type ToolSet,
} from "ai";
import { MockLanguageModelV3 } from "ai/test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";

const mocks = vi.hoisted(() => {
  const baseModel = {
    specificationVersion: "v3" as const,
    provider: "test",
    modelId: "base",
    supportedUrls: {},
    doGenerate: vi.fn(),
    doStream: vi.fn(),
  };
  const wrappedModel = { ...baseModel, modelId: "wrapped" };
  return {
    baseModel,
    wrappedModel,
    streamText: vi.fn(),
    generateText: vi.fn(),
    wrapLanguageModel: vi.fn<typeof import("ai")["wrapLanguageModel"]>(
      () => wrappedModel,
    ),
    getProviderModel: vi.fn(() => baseModel),
  };
});

vi.mock("ai", async () => {
  const actual = await vi.importActual<typeof import("ai")>("ai");
  return {
    ...actual,
    streamText: mocks.streamText,
    generateText: mocks.generateText,
    wrapLanguageModel: mocks.wrapLanguageModel,
  };
});

vi.mock("./utils", async () => {
  const actual = await vi.importActual<typeof import("./utils")>("./utils");
  return { ...actual, getProviderModel: mocks.getProviderModel };
});

// This suite pins middleware and usage wiring, not diagnostics; identity
// pass-through keeps the model assertions about middleware alone.
vi.mock("../observability", async () => {
  const actual =
    await vi.importActual<typeof import("../observability")>(
      "../observability",
    );
  return { ...actual, withModelCallDiagnostics: (model: unknown) => model };
});

const { generateObjectResponse, onUsage, runWithStepContext, streamResponse } =
  await import("./ai");

function emptyStreamResult() {
  return {
    fullStream: (async function* () {
      yield* [];
    })(),
    response: Promise.resolve({ messages: [] }),
  };
}

function step(inputTokens: number, outputTokens: number) {
  return {
    usage: {
      inputTokens,
      outputTokens,
      totalTokens: inputTokens + outputTokens,
    },
    providerMetadata: undefined,
  } as unknown as Parameters<StreamTextOnStepFinishCallback<ToolSet>>[0];
}

function stepWithCache(
  inputTokens: number,
  outputTokens: number,
  cacheReadTokens: number,
  cacheWriteTokens: number,
) {
  return {
    usage: {
      inputTokens,
      outputTokens,
      totalTokens: inputTokens + outputTokens,
      inputTokenDetails: { cacheReadTokens, cacheWriteTokens },
    },
    providerMetadata: undefined,
  } as unknown as Parameters<StreamTextOnStepFinishCallback<ToolSet>>[0];
}

function objectResult(
  inputTokens: number,
  outputTokens: number,
  cacheReadTokens = 0,
  cacheWriteTokens = 0,
) {
  return {
    output: { result: "ok" },
    usage: {
      inputTokens,
      outputTokens,
      ...(cacheReadTokens > 0 || cacheWriteTokens > 0
        ? { inputTokenDetails: { cacheReadTokens, cacheWriteTokens } }
        : {}),
    },
    providerMetadata: undefined,
  };
}

const objectSchema = z.object({ result: z.string() });

/** Like the SDK: reports the step to `onStepFinish` before resolving. */
function sdkGenerate(result: ReturnType<typeof objectResult>) {
  return async (opts: { onStepFinish?: (step: unknown) => unknown }) => {
    await opts.onStepFinish?.(result);
    return result;
  };
}

/** The usage context of one physical model call. */
function perCall(context: Record<string, unknown>) {
  return {
    ...context,
    usageEventId: expect.any(String),
    occurredAt: expect.stringMatching(ISO_TIMESTAMP),
  };
}

const ISO_TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

function streamCall(index: number) {
  const call = mocks.streamText.mock.calls[index];
  if (!call) throw new Error(`Missing streamText call ${index}`);
  return call[0] as {
    model: unknown;
    maxRetries: number;
    onStepFinish: StreamTextOnStepFinishCallback<ToolSet>;
  };
}

async function providerFinish(
  index: number,
  event: Parameters<StreamTextOnStepFinishCallback<ToolSet>>[0],
) {
  const wrapper = mocks.wrapLanguageModel.mock.calls[index]?.[0];
  if (!wrapper) throw new Error(`Missing provider wrapper ${index}`);
  const actual = await vi.importActual<typeof import("ai")>("ai");
  const model = actual.wrapLanguageModel({
    ...wrapper,
    model: new MockLanguageModelV3({
      doStream: async () => ({
        stream: new ReadableStream({
          start(controller) {
            controller.enqueue({
              type: "finish",
              finishReason: { unified: "stop", raw: "stop" },
              usage: {
                inputTokens: {
                  total: event.usage.inputTokens,
                  noCache: undefined,
                  cacheRead: event.usage.inputTokenDetails?.cacheReadTokens,
                  cacheWrite: event.usage.inputTokenDetails?.cacheWriteTokens,
                },
                outputTokens: {
                  total: event.usage.outputTokens,
                  text: undefined,
                  reasoning: undefined,
                },
              },
            });
            controller.close();
          },
        }),
      }),
    }),
  });
  const result = await model.doStream({ prompt: [] });
  const reader = result.stream.getReader();
  while (!(await reader.read()).done) {}
  await streamCall(index).onStepFinish(event);
}

function generateCall(index: number) {
  const call = mocks.generateText.mock.calls[index];
  if (!call) throw new Error(`Missing generateText call ${index}`);
  return call[0] as { model: unknown };
}

describe("streamResponse durability hooks", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.getProviderModel.mockReturnValue(mocks.baseModel);
    mocks.wrapLanguageModel.mockReturnValue(mocks.wrappedModel);
    mocks.streamText.mockImplementation(emptyStreamResult);
  });

  afterEach(() => {
    onUsage(null);
  });

  describe("languageModelMiddleware", () => {
    it("wraps only for stream cleanup when host middleware is unset", () => {
      streamResponse({ model: "test-model", prompt: "hi" });
      expect(mocks.wrapLanguageModel).toHaveBeenCalledOnce();
      expect(mocks.wrapLanguageModel).toHaveBeenCalledWith({
        model: {
          ...mocks.baseModel,
          doGenerate: expect.any(Function),
          doStream: expect.any(Function),
        },
        middleware: {
          specificationVersion: "v3",
          transformParams: expect.any(Function),
          wrapStream: expect.any(Function),
        },
      });
      expect(streamCall(0).model).toBe(mocks.wrappedModel);
      expect(streamCall(0).maxRetries).toBe(3);
    });

    it("wraps host middleware before stream cleanup", () => {
      const attemptModel = { ...mocks.baseModel, modelId: "attempt" };
      mocks.wrapLanguageModel
        .mockReturnValueOnce(mocks.wrappedModel)
        .mockReturnValueOnce(attemptModel);
      const middleware: LanguageModelMiddleware = {
        specificationVersion: "v3",
      };
      streamResponse({
        model: "test-model",
        prompt: "hi",
        languageModelMiddleware: middleware,
      });
      expect(mocks.wrapLanguageModel).toHaveBeenCalledTimes(2);
      expect(mocks.wrapLanguageModel).toHaveBeenNthCalledWith(1, {
        model: {
          ...mocks.baseModel,
          doGenerate: expect.any(Function),
          doStream: expect.any(Function),
        },
        middleware,
      });
      expect(mocks.wrapLanguageModel).toHaveBeenNthCalledWith(2, {
        model: mocks.wrappedModel,
        middleware: {
          specificationVersion: "v3",
          transformParams: expect.any(Function),
          wrapStream: expect.any(Function),
        },
      });
      expect(streamCall(0).model).toBe(attemptModel);
    });
  });

  describe("usageRecorder", () => {
    it("falls back to the global usage callback when no recorder is set", async () => {
      const globalUsage = vi.fn();
      onUsage(globalUsage);
      streamResponse({ model: "test-model", prompt: "hi" });
      await providerFinish(0, step(11, 7));
      expect(globalUsage).toHaveBeenCalledOnce();
      // Both the global callback and the per-run recorder receive the same
      // cache-aware context.
      expect(globalUsage).toHaveBeenCalledWith(
        "test-model",
        11,
        7,
        perCall({
          cacheReadTokens: 0,
          cacheWriteTokens: 0,
        }),
      );
    });

    it("routes usage to the per-run recorder and skips the global when set", async () => {
      const globalUsage = vi.fn();
      const usageRecorder = vi.fn();
      onUsage(globalUsage);
      streamResponse({ model: "test-model", prompt: "hi", usageRecorder });
      await providerFinish(0, step(11, 7));
      expect(usageRecorder).toHaveBeenCalledOnce();
      expect(usageRecorder).toHaveBeenCalledWith(
        "test-model",
        11,
        7,
        perCall({
          cacheReadTokens: 0,
          cacheWriteTokens: 0,
        }),
      );
      expect(globalUsage).not.toHaveBeenCalled();
    });

    it("attributes usage to the active run's step context", async () => {
      const usageRecorder = vi.fn();
      streamResponse({ model: "test-model", prompt: "hi", usageRecorder });
      await runWithStepContext(
        { sessionId: "ses_durable", seedStepSeq: 4 },
        () => providerFinish(0, step(11, 7)),
      );
      expect(usageRecorder).toHaveBeenCalledWith(
        "test-model",
        11,
        7,
        perCall({
          sessionId: "ses_durable",
          stepSeq: 4,
          cacheReadTokens: 0,
          cacheWriteTokens: 0,
        }),
      );
    });

    it("ids each step by session, stepSeq and call ordinal 0", async () => {
      const usageRecorder = vi.fn();
      streamResponse({ model: "test-model", prompt: "hi", usageRecorder });
      await runWithStepContext({ sessionId: "ses_durable" }, async () => {
        await providerFinish(0, step(11, 7));
        await providerFinish(0, step(5, 1));
      });
      expect(
        usageRecorder.mock.calls.map(([, , , ctx]) => ctx.usageEventId),
      ).toEqual(["ses_durable:0:0", "ses_durable:1:0"]);
    });

    it("leaves tool-repair usage to the repair, which reports it itself", async () => {
      const usageRecorder = vi.fn();
      streamResponse({ model: "test-model", prompt: "hi", usageRecorder });
      const repair = Object.assign(step(3, 2), {
        response: { id: "tool-repair", timestamp: new Date(), messages: [] },
      });
      await runWithStepContext({ sessionId: "ses_durable" }, () =>
        streamCall(0).onStepFinish(repair),
      );
      expect(usageRecorder).not.toHaveBeenCalled();
    });

    it("mints a random id outside any session", async () => {
      const usageRecorder = vi.fn();
      streamResponse({ model: "test-model", prompt: "hi", usageRecorder });
      await providerFinish(0, step(11, 7));
      await providerFinish(0, step(5, 1));
      const ids = usageRecorder.mock.calls.map(
        ([, , , ctx]) => ctx.usageEventId,
      );
      expect(ids[0]).toMatch(/^[0-9a-f-]{36}$/);
      expect(ids[0]).not.toBe(ids[1]);
    });

    it("reserves explicit recorder identity for zero-token primary steps", async () => {
      const usageRecorder = vi.fn();
      streamResponse({ model: "test-model", prompt: "hi", usageRecorder });
      await providerFinish(0, step(0, 0));
      expect(usageRecorder).toHaveBeenCalledExactlyOnceWith(
        "test-model",
        0,
        0,
        perCall({ cacheReadTokens: 0, cacheWriteTokens: 0 }),
      );
    });

    it("passes the cached and uncached split to the recorder", async () => {
      const usageRecorder = vi.fn();
      streamResponse({ model: "test-model", prompt: "hi", usageRecorder });
      await providerFinish(0, stepWithCache(11, 7, 4, 2));
      expect(usageRecorder).toHaveBeenCalledWith(
        "test-model",
        11,
        7,
        perCall({
          cacheReadTokens: 4,
          cacheWriteTokens: 2,
        }),
      );
    });

    it("keeps concurrent recorders scoped to their own model loops", async () => {
      const recorderA = vi.fn();
      const recorderB = vi.fn();
      streamResponse({
        model: "model-a",
        prompt: "a",
        usageRecorder: recorderA,
      });
      streamResponse({
        model: "model-b",
        prompt: "b",
        usageRecorder: recorderB,
      });
      await Promise.all([
        providerFinish(0, step(3, 5)),
        providerFinish(1, step(13, 17)),
      ]);
      expect(recorderA).toHaveBeenCalledWith(
        "model-a",
        3,
        5,
        perCall({
          cacheReadTokens: 0,
          cacheWriteTokens: 0,
        }),
      );
      expect(recorderB).toHaveBeenCalledWith(
        "model-b",
        13,
        17,
        perCall({
          cacheReadTokens: 0,
          cacheWriteTokens: 0,
        }),
      );
    });
  });
});

describe("generateObjectResponse usageRecorder", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.getProviderModel.mockReturnValue(mocks.baseModel);
    mocks.generateText.mockImplementation(sdkGenerate(objectResult(11, 7)));
  });

  afterEach(() => {
    onUsage(null);
  });

  it("falls back to the global usage callback when no recorder is set", async () => {
    const globalUsage = vi.fn();
    onUsage(globalUsage);
    await generateObjectResponse({
      model: "test-model",
      schema: objectSchema,
      prompt: "hi",
    });
    expect(globalUsage).toHaveBeenCalledOnce();
    expect(globalUsage).toHaveBeenCalledWith(
      "test-model",
      11,
      7,
      perCall({
        cacheReadTokens: 0,
        cacheWriteTokens: 0,
      }),
    );
  });

  it("routes usage to the per-run recorder and skips the global when set", async () => {
    const globalUsage = vi.fn();
    const usageRecorder = vi.fn();
    onUsage(globalUsage);
    await generateObjectResponse({
      model: "test-model",
      schema: objectSchema,
      prompt: "hi",
      usageRecorder,
    });
    expect(usageRecorder).toHaveBeenCalledOnce();
    expect(usageRecorder).toHaveBeenCalledWith(
      "test-model",
      11,
      7,
      perCall({
        cacheReadTokens: 0,
        cacheWriteTokens: 0,
      }),
    );
    expect(globalUsage).not.toHaveBeenCalled();
  });

  it("attributes usage to the active run's step context", async () => {
    const usageRecorder = vi.fn();
    await runWithStepContext({ sessionId: "ses_durable", seedStepSeq: 4 }, () =>
      generateObjectResponse({
        model: "test-model",
        schema: objectSchema,
        prompt: "hi",
        usageRecorder,
      }),
    );
    expect(usageRecorder).toHaveBeenCalledWith(
      "test-model",
      11,
      7,
      perCall({
        sessionId: "ses_durable",
        stepSeq: 4,
        cacheReadTokens: 0,
        cacheWriteTokens: 0,
      }),
    );
  });

  it("reports each schema-validation failure and its retry as separate calls", async () => {
    const usageRecorder = vi.fn();
    const invalid = new NoObjectGeneratedError({
      message: "No object generated: response did not match schema.",
      text: "{}",
      response: { id: "r", timestamp: new Date(), modelId: "m" },
      usage: objectResult(3, 2).usage as LanguageModelUsage,
      finishReason: "stop",
    });
    mocks.generateText.mockImplementationOnce(
      async (opts: { onStepFinish?: (step: unknown) => unknown }) => {
        await opts.onStepFinish?.(objectResult(3, 2));
        throw invalid;
      },
    );
    await expect(
      runWithStepContext({ sessionId: "ses_durable" }, () =>
        generateObjectResponse({
          model: "test-model",
          schema: objectSchema,
          prompt: "hi",
          usageRecorder,
        }),
      ),
    ).rejects.toBe(invalid);
    await runWithStepContext({ sessionId: "ses_durable", seedStepSeq: 1 }, () =>
      generateObjectResponse({
        model: "test-model",
        schema: objectSchema,
        prompt: "hi",
        usageRecorder,
      }),
    );
    expect(usageRecorder.mock.calls).toEqual([
      [
        "test-model",
        3,
        2,
        perCall({
          sessionId: "ses_durable",
          stepSeq: 0,
          cacheReadTokens: 0,
          cacheWriteTokens: 0,
        }),
      ],
      [
        "test-model",
        11,
        7,
        perCall({
          sessionId: "ses_durable",
          stepSeq: 1,
          cacheReadTokens: 0,
          cacheWriteTokens: 0,
        }),
      ],
    ]);
    expect(
      usageRecorder.mock.calls.map(([, , , ctx]) => ctx.usageEventId),
    ).toEqual(["ses_durable:0:0", "ses_durable:1:0"]);
  });

  it("does not fire usage for zero-token responses", async () => {
    mocks.generateText.mockImplementation(sdkGenerate(objectResult(0, 0)));
    const usageRecorder = vi.fn();
    await generateObjectResponse({
      model: "test-model",
      schema: objectSchema,
      prompt: "hi",
      usageRecorder,
    });
    expect(usageRecorder).not.toHaveBeenCalled();
  });

  it("passes the cached and uncached split to the recorder", async () => {
    mocks.generateText.mockImplementation(
      sdkGenerate(objectResult(11, 7, 4, 2)),
    );
    const usageRecorder = vi.fn();
    await generateObjectResponse({
      model: "test-model",
      schema: objectSchema,
      prompt: "hi",
      usageRecorder,
    });
    expect(usageRecorder).toHaveBeenCalledWith(
      "test-model",
      11,
      7,
      perCall({
        cacheReadTokens: 4,
        cacheWriteTokens: 2,
      }),
    );
  });
});

describe("generateObjectResponse languageModelMiddleware", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.getProviderModel.mockReturnValue(mocks.baseModel);
    mocks.wrapLanguageModel.mockReturnValue(mocks.wrappedModel);
    mocks.generateText.mockImplementation(sdkGenerate(objectResult(11, 7)));
  });

  it("passes the raw model through and never wraps when unset", async () => {
    await generateObjectResponse({
      model: "test-model",
      schema: objectSchema,
      prompt: "hi",
    });
    expect(mocks.wrapLanguageModel).not.toHaveBeenCalled();
    expect(generateCall(0).model).toBe(mocks.baseModel);
  });

  it("wraps the model with the middleware when set", async () => {
    const middleware: LanguageModelMiddleware = { specificationVersion: "v3" };
    await generateObjectResponse({
      model: "test-model",
      schema: objectSchema,
      prompt: "hi",
      languageModelMiddleware: middleware,
    });
    expect(mocks.wrapLanguageModel).toHaveBeenCalledOnce();
    expect(mocks.wrapLanguageModel).toHaveBeenCalledWith({
      model: mocks.baseModel,
      middleware,
    });
    expect(generateCall(0).model).toBe(mocks.wrappedModel);
  });

  it("routes the structured call through the middleware's wrapGenerate", async () => {
    const actual = await vi.importActual<typeof import("ai")>("ai");
    mocks.wrapLanguageModel.mockImplementation(actual.wrapLanguageModel);
    mocks.baseModel.doGenerate.mockResolvedValue({
      content: [],
      finishReason: "stop",
      usage: {},
      warnings: [],
    });
    const wrapGenerate = vi.fn<
      NonNullable<LanguageModelMiddleware["wrapGenerate"]>
    >(({ doGenerate }) => doGenerate());
    mocks.generateText.mockImplementation(
      async ({ model }: { model: Exclude<LanguageModel, string> }) => {
        await model.doGenerate({ prompt: [] });
        return objectResult(11, 7);
      },
    );

    await generateObjectResponse({
      model: "test-model",
      schema: objectSchema,
      prompt: "hi",
      languageModelMiddleware: { specificationVersion: "v3", wrapGenerate },
    });

    expect(wrapGenerate).toHaveBeenCalledOnce();
    expect(mocks.baseModel.doGenerate).toHaveBeenCalledOnce();
  });
});

describe("usage sink resolution", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.getProviderModel.mockReturnValue(mocks.baseModel);
    mocks.wrapLanguageModel.mockReturnValue(mocks.wrappedModel);
    mocks.streamText.mockImplementation(emptyStreamResult);
    mocks.generateText.mockImplementation(sdkGenerate(objectResult(11, 7)));
  });

  afterEach(() => {
    onUsage(null);
  });

  it("uses the ALS run sink when no recorder is set", async () => {
    const usageSink = vi.fn();
    streamResponse({ model: "test-model", prompt: "hi" });
    await runWithStepContext({ sessionId: "ses_als", usageSink }, () =>
      providerFinish(0, step(11, 7)),
    );
    expect(usageSink).toHaveBeenCalledWith(
      "test-model",
      11,
      7,
      perCall({
        sessionId: "ses_als",
        stepSeq: 0,
        cacheReadTokens: 0,
        cacheWriteTokens: 0,
      }),
    );
  });

  it("lets an explicit recorder win over the ALS sink and ambient callback", async () => {
    const ambient = vi.fn();
    const usageSink = vi.fn();
    const usageRecorder = vi.fn();
    onUsage(ambient);
    streamResponse({ model: "test-model", prompt: "hi", usageRecorder });
    await runWithStepContext({ sessionId: "ses_als", usageSink }, () =>
      providerFinish(0, step(11, 7)),
    );
    expect(usageRecorder).toHaveBeenCalledOnce();
    expect(usageSink).not.toHaveBeenCalled();
    expect(ambient).not.toHaveBeenCalled();
  });

  it("falls back to onUsage outside any run context", async () => {
    const ambient = vi.fn();
    onUsage(ambient);
    streamResponse({ model: "test-model", prompt: "hi" });
    await providerFinish(0, step(11, 7));
    expect(ambient).toHaveBeenCalledOnce();
  });

  it("keeps concurrent ALS sinks isolated", async () => {
    const sinkA = vi.fn();
    const sinkB = vi.fn();
    streamResponse({ model: "model-a", prompt: "a" });
    streamResponse({ model: "model-b", prompt: "b" });
    await Promise.all([
      runWithStepContext({ sessionId: "ses_a", usageSink: sinkA }, () =>
        providerFinish(0, step(3, 5)),
      ),
      runWithStepContext({ sessionId: "ses_b", usageSink: sinkB }, () =>
        providerFinish(1, step(13, 17)),
      ),
    ]);
    expect(sinkA).toHaveBeenCalledWith(
      "model-a",
      3,
      5,
      perCall({
        sessionId: "ses_a",
        stepSeq: 0,
        cacheReadTokens: 0,
        cacheWriteTokens: 0,
      }),
    );
    expect(sinkB).toHaveBeenCalledWith(
      "model-b",
      13,
      17,
      perCall({
        sessionId: "ses_b",
        stepSeq: 0,
        cacheReadTokens: 0,
        cacheWriteTokens: 0,
      }),
    );
  });

  it("generateObjectResponse records via ALS without opts.usageRecorder", async () => {
    const usageSink = vi.fn();
    await runWithStepContext(
      { sessionId: "ses_als", seedStepSeq: 2, usageSink },
      () =>
        generateObjectResponse({
          model: "test-model",
          schema: objectSchema,
          prompt: "hi",
        }),
    );
    expect(usageSink).toHaveBeenCalledWith(
      "test-model",
      11,
      7,
      perCall({
        sessionId: "ses_als",
        stepSeq: 2,
        cacheReadTokens: 0,
        cacheWriteTokens: 0,
      }),
    );
  });

  it("inherits the ALS sink across nested runWithStepContext calls", async () => {
    const usageSink = vi.fn();
    streamResponse({ model: "test-model", prompt: "hi" });
    await runWithStepContext({ sessionId: "ses_outer", usageSink }, () =>
      runWithStepContext({ sessionId: "ses_inner", seedStepSeq: 9 }, () =>
        providerFinish(0, step(11, 7)),
      ),
    );
    expect(usageSink).toHaveBeenCalledWith(
      "test-model",
      11,
      7,
      perCall({
        sessionId: "ses_inner",
        stepSeq: 9,
        cacheReadTokens: 0,
        cacheWriteTokens: 0,
      }),
    );
  });
});
