import type {
  LanguageModelV3CallOptions,
  LanguageModelV3Prompt,
  LanguageModelV3StreamPart,
  LanguageModelV3StreamResult,
} from "@ai-sdk/provider";
import {
  APICallError,
  type ModelMessage,
  type StepResult,
  simulateReadableStream,
  stepCountIs,
  type ToolSet,
} from "ai";
import { MockLanguageModelV3 } from "ai/test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { setLogSink } from "../logger/structured";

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
const { getMaxOutputTokens } = await import("./models");

const GLM = "global.zai.glm-5.4";
const OPUS = "global.anthropic.claude-opus-4-6-v1";
const HAIKU = "claude-haiku-4-5";
const usage = {
  inputTokens: { total: 100, noCache: 100, cacheRead: 0, cacheWrite: 0 },
  outputTokens: { total: 10, text: 10, reasoning: undefined },
};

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

let probeCalls = 0;
function probeCall(): LanguageModelV3StreamResult {
  return streamOf([
    {
      type: "tool-call",
      toolCallId: `tc_probe_${++probeCalls}`,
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

/** A provider rejecting the request, as the SDK sees it: retryable, with no wait asked for. */
function rejected(
  statusCode: number,
  message = `provider returned ${statusCode}`,
) {
  return new APICallError({
    message,
    url: "https://example.test",
    requestBodyValues: {},
    statusCode,
    responseHeaders: { "retry-after-ms": "0" },
  });
}

const contextTooLong = () =>
  new APICallError({
    message: "prompt is too long: 300000 tokens > 200000 maximum",
    url: "https://example.test",
    requestBodyValues: {},
    statusCode: 400,
    isRetryable: false,
  });

type DoStream = (
  options: LanguageModelV3CallOptions,
) => Promise<LanguageModelV3StreamResult>;

function mockModel(id: string, doStream: DoStream) {
  const fn = vi.fn(doStream);
  models.set(id, new MockLanguageModelV3({ modelId: id, doStream: fn }));
  return fn;
}

const throwing =
  (error: () => unknown): DoStream =>
  async () => {
    throw error();
  };

const isSummary = (options: LanguageModelV3CallOptions) =>
  JSON.stringify(options.prompt).includes("Compact this conversation");

async function drain(stream: {
  fullStream: AsyncIterable<{ type: string; text?: string }>;
}) {
  let text = "";
  for await (const part of stream.fullStream) {
    if (part.type === "text-delta") text += part.text ?? "";
  }
  return text;
}

const probeTool = () => {
  const execute = vi.fn(async () => "probed");
  return {
    execute,
    tools: {
      probe: { inputSchema: z.object({ target: z.string() }), execute },
    },
  };
};

let logLines: Record<string, unknown>[] = [];
const fallbackWarnings = () =>
  logLines.filter(
    (line) =>
      line.msg === "Model rate limited; switching to its fallback model",
  );

beforeEach(() => {
  models.clear();
  probeCalls = 0;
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
  it("re-sends the call to the fallback after two retries on the primary", async () => {
    const primary = mockModel(
      GLM,
      throwing(() => rejected(429)),
    );
    const fallback = mockModel(OPUS, async () => textStream("served"));
    const served: string[] = [];

    const stream = streamResponse({
      prompt: "p",
      model: GLM,
      fallbackModel: OPUS,
      sessionId: "ses_fallback",
      silent: true,
      usageRecorder: async (model) => {
        served.push(model);
      },
    });

    expect(await stream.text).toBe("served");
    expect(primary).toHaveBeenCalledTimes(3);
    expect(fallback).toHaveBeenCalledTimes(1);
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
    const primary = mockModel(
      GLM,
      throwing(() => rejected(status)),
    );
    const fallback = mockModel(OPUS, async () => textStream("served"));

    await drain(
      streamResponse({
        prompt: "p",
        model: GLM,
        fallbackModel: OPUS,
        silent: true,
      }),
    );

    expect(primary).toHaveBeenCalledTimes(3);
    expect(fallback).toHaveBeenCalledTimes(1);
  });

  it.each([
    [400, "provider returned 400"],
    [401, "provider returned 401"],
    [403, "Too many requests, please wait before trying again"],
  ])("never switches on a %i, whatever its message says", async (status, message) => {
    const primary = mockModel(
      GLM,
      throwing(() => rejected(status, message)),
    );
    const fallback = mockModel(OPUS, async () => textStream("served"));

    await expect(
      drain(
        streamResponse({
          prompt: "p",
          model: GLM,
          fallbackModel: OPUS,
          silent: true,
        }),
      ),
    ).rejects.toThrow(message);

    // A 403 that reads like a rate limit is still retried on the primary, as before.
    expect(primary).toHaveBeenCalled();
    expect(fallback).not.toHaveBeenCalled();
    expect(fallbackWarnings()).toEqual([]);
  });

  it("treats a 429 that mentions a token limit as a rate limit, not a context overflow", async () => {
    const primary = mockModel(
      GLM,
      throwing(() =>
        rejected(429, "Too many tokens: input token limit per minute exceeded"),
      ),
    );
    const fallback = mockModel(OPUS, async () => textStream("served"));

    const stream = streamResponse({
      prompt: "continue",
      messages: [
        { role: "user", content: "start" },
        { role: "assistant", content: "noted" },
        { role: "user", content: "continue" },
      ],
      model: GLM,
      fallbackModel: OPUS,
      silent: true,
    });

    expect(await stream.text).toBe("served");
    expect(primary).toHaveBeenCalledTimes(3);
    expect(fallback.mock.calls.filter(([call]) => isSummary(call))).toEqual([]);
  });

  it("does not switch on a throttle after the stream started; it retries the primary as today", async () => {
    let calls = 0;
    const primary = mockModel(GLM, async () =>
      ++calls === 1
        ? streamOf([
            { type: "stream-start", warnings: [] },
            { type: "error", error: rejected(429) },
          ])
        : textStream("served"),
    );
    const fallback = mockModel(OPUS, async () => textStream("fallback"));

    await drain(
      streamResponse({
        prompt: "p",
        model: GLM,
        fallbackModel: OPUS,
        silent: true,
      }),
    );

    expect(primary).toHaveBeenCalledTimes(2);
    expect(fallback).not.toHaveBeenCalled();
  });

  it("keeps the primary's legacy effort on the fallback", async () => {
    mockModel(
      GLM,
      throwing(() => rejected(429)),
    );
    const fallback = mockModel(OPUS, async () => textStream("served"));

    await drain(
      streamResponse({
        prompt: "p",
        model: GLM,
        fallbackModel: OPUS,
        openAIReasoningEffort: "high",
        silent: true,
      }),
    );

    expect(fallback.mock.calls[0]?.[0].providerOptions).toEqual(
      expect.objectContaining({
        bedrock: expect.objectContaining({
          reasoningConfig: expect.objectContaining({
            maxReasoningEffort: "high",
          }),
        }),
      }),
    );
  });

  it("clamps output tokens to the fallback's ceiling", async () => {
    mockModel(
      OPUS,
      throwing(() => rejected(429)),
    );
    const fallback = mockModel(HAIKU, async () => textStream("served"));

    await drain(
      streamResponse({
        prompt: "p",
        model: OPUS,
        fallbackModel: HAIKU,
        silent: true,
      }),
    );

    const sent = fallback.mock.calls[0]?.[0].maxOutputTokens;
    expect(sent).toBeLessThanOrEqual(getMaxOutputTokens(HAIKU));
    expect(getMaxOutputTokens(OPUS)).toBeGreaterThan(getMaxOutputTokens(HAIKU));
  });

  it("stays on the fallback for the rest of the stream, and keeps earlier tool results", async () => {
    let primaryCalls = 0;
    const primary = mockModel(GLM, async () => {
      if (++primaryCalls === 1) return probeCall();
      throw rejected(429);
    });
    let fallbackCalls = 0;
    const fallback = mockModel(OPUS, async () =>
      ++fallbackCalls === 1 ? probeCall() : textStream("done"),
    );
    const { execute, tools } = probeTool();

    await drain(
      streamResponse({
        prompt: "map the login flow",
        model: GLM,
        fallbackModel: OPUS,
        tools,
        stopWhen: stepCountIs(5),
        silent: true,
      }),
    );

    expect(primary).toHaveBeenCalledTimes(4);
    expect(fallback).toHaveBeenCalledTimes(2);
    expect(execute).toHaveBeenCalledTimes(2);
    const firstFallbackPrompt = JSON.stringify(
      fallback.mock.calls[0]?.[0].prompt,
    );
    expect(firstFallbackPrompt).toContain("map the login flow");
    expect(firstFallbackPrompt).toContain("tc_probe_1");
    expect(firstFallbackPrompt).toContain("probed");
  });

  it("starts the next stream on the primary again", async () => {
    let primaryCalls = 0;
    const primary = mockModel(GLM, async () => {
      if (++primaryCalls <= 3) throw rejected(429);
      return textStream("primary");
    });
    mockModel(OPUS, async () => textStream("fallback"));

    const first = streamResponse({
      prompt: "p",
      model: GLM,
      fallbackModel: OPUS,
      silent: true,
    });
    expect(await first.text).toBe("fallback");
    const next = streamResponse({
      prompt: "p",
      model: GLM,
      fallbackModel: OPUS,
      silent: true,
    });
    expect(await next.text).toBe("primary");
    expect(primary).toHaveBeenCalledTimes(4);
  });

  it("retries a throttled fallback and then fails, with no second switch", async () => {
    const primary = mockModel(
      GLM,
      throwing(() => rejected(429)),
    );
    const fallback = mockModel(
      OPUS,
      throwing(() => rejected(429)),
    );

    await expect(
      drain(
        streamResponse({
          prompt: "p",
          model: GLM,
          fallbackModel: OPUS,
          silent: true,
        }),
      ),
    ).rejects.toThrow();

    expect(primary).toHaveBeenCalledTimes(3);
    expect(fallback.mock.calls.length).toBeGreaterThan(1);
    expect(fallbackWarnings()).toHaveLength(1);
  });

  it("retries the same model when the fallback is the primary", async () => {
    let calls = 0;
    const model = mockModel(OPUS, async () => {
      if (++calls <= 3) throw rejected(429);
      return textStream("served");
    });

    const stream = streamResponse({
      prompt: "p",
      model: OPUS,
      fallbackModel: OPUS,
      silent: true,
    });

    expect(await stream.text).toBe("served");
    expect(model).toHaveBeenCalledTimes(4);
  });

  it("keeps retrying the primary alone when no fallback is configured", async () => {
    let calls = 0;
    const primary = mockModel(GLM, async () => {
      if (++calls <= 5) throw rejected(429);
      return textStream("served");
    });
    const other = mockModel(OPUS, async () => textStream("fallback"));

    const text = await drain(
      streamResponse({ prompt: "p", model: GLM, silent: true }),
    );

    expect(text).toBe("served");
    expect(primary).toHaveBeenCalledTimes(6);
    expect(other).not.toHaveBeenCalled();
    expect(fallbackWarnings()).toEqual([]);
  });

  describe("history bound to the primary", () => {
    const history: ModelMessage[] = [
      { role: "user", content: "start" },
      {
        role: "assistant",
        content: [
          {
            type: "reasoning",
            text: "primary thoughts",
            providerOptions: { bedrock: { signature: "sig" } },
          },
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
      const seen: LanguageModelV3Prompt[] = [];
      let calls = 0;
      const serve: DoStream = async ({ prompt }) => {
        seen.push(prompt);
        return textStream("served");
      };
      if (primaryId === fallbackId) {
        mockModel(primaryId, async (options) => {
          if (++calls <= 3) throw rejected(429);
          return serve(options);
        });
      } else {
        mockModel(
          primaryId,
          throwing(() => rejected(429)),
        );
        mockModel(fallbackId, serve);
      }
      await drain(
        streamResponse({
          prompt: "continue",
          system: "You are a tester.",
          messages: history,
          model: primaryId,
          fallbackModel: fallbackId,
          silent: true,
        }),
      );
      expect(seen).toHaveLength(1);
      return seen[0] ?? [];
    }

    it("loses its reasoning, signatures and cache points on another model", async () => {
      const prompt = await promptSeenByFallback(OPUS, GLM);
      expect(reasoningIn(prompt)).toEqual([]);
      expect(JSON.stringify(prompt)).not.toContain("cachePoint");
      expect(JSON.stringify(prompt)).not.toContain("sig");
      expect(JSON.stringify(prompt)).toContain("noted");
      expect(prompt.filter((message) => message.role === "system")).toEqual([
        expect.objectContaining({ content: "You are a tester." }),
      ]);
    });

    it("gets the fallback's own cache points on its system prompt and last message", async () => {
      const prompt = await promptSeenByFallback(GLM, OPUS);
      const cached = prompt.flatMap((message, i) =>
        JSON.stringify(message.providerOptions ?? {}).includes("cachePoint")
          ? [
              message.role === "system"
                ? "system"
                : i === prompt.length - 1
                  ? "last"
                  : i,
            ]
          : [],
      );
      expect(cached).toEqual(["system", "last"]);
    });

    it("is kept when the fallback is the same model", async () => {
      const prompt = await promptSeenByFallback(OPUS, OPUS);
      expect(reasoningIn(prompt)).toHaveLength(1);
    });
  });

  describe("context compaction", () => {
    const history: ModelMessage[] = [
      { role: "user", content: "start" },
      { role: "assistant", content: "noted" },
      { role: "user", content: "continue" },
    ];

    it("re-sends a throttled summary to the fallback, reports its usage as the fallback's, and serves the rest of the stream on it", async () => {
      const primary = mockModel(GLM, async (options) => {
        if (isSummary(options)) throw rejected(429);
        throw contextTooLong();
      });
      const fallback = mockModel(OPUS, async (options) =>
        textStream(isSummary(options) ? "summary" : "served"),
      );
      const summaries: StepResult<ToolSet>[] = [];
      const recorded: string[] = [];

      const stream = streamResponse({
        prompt: "continue",
        messages: history,
        model: GLM,
        fallbackModel: OPUS,
        silent: true,
        usageRecorder: async (model) => {
          recorded.push(model);
        },
        onStepFinish: (step) => {
          if (step.response.id === "summarization") summaries.push(step);
        },
      });
      await drain(stream);

      expect(
        primary.mock.calls.filter(([call]) => isSummary(call)),
      ).toHaveLength(3);
      expect(fallback.mock.calls.map(([call]) => isSummary(call))).toEqual([
        true,
        false,
      ]);
      expect(summaries.map((step) => step.response.modelId)).toEqual([OPUS]);
      expect(recorded).toEqual([OPUS]);
      expect(fallbackWarnings()).toHaveLength(1);
    });

    it("keeps the stream on the fallback after a throttled proactive summary", async () => {
      const large: ModelMessage[] = [
        { role: "user", content: "start" },
        { role: "assistant", content: "x ".repeat(2_000_000) },
        { role: "user", content: "continue" },
      ];
      const primary = mockModel(GLM, async (options) => {
        if (isSummary(options)) throw rejected(429);
        return textStream("primary");
      });
      const fallback = mockModel(OPUS, async (options) =>
        textStream(isSummary(options) ? "summary" : "served"),
      );

      const text = await drain(
        streamResponse({
          prompt: "continue",
          messages: large,
          model: GLM,
          fallbackModel: OPUS,
          silent: true,
        }),
      );

      expect(text).toBe("served");
      expect(primary.mock.calls.every(([call]) => isSummary(call))).toBe(true);
      expect(fallback.mock.calls.map(([call]) => isSummary(call))).toEqual([
        true,
        false,
      ]);
    });

    it("never runs more tools than the step limit after a throttled summary", async () => {
      async function toolRuns(throttleSummary: boolean) {
        models.clear();
        let mainCalls = 0;
        mockModel(GLM, async (options) => {
          if (isSummary(options)) {
            if (throttleSummary) throw rejected(429);
            return textStream("summary");
          }
          if (++mainCalls === 2) throw contextTooLong();
          return probeCall();
        });
        mockModel(OPUS, async (options) =>
          isSummary(options) ? textStream("summary") : probeCall(),
        );
        const { execute, tools } = probeTool();
        await drain(
          streamResponse({
            prompt: "map the login flow",
            model: GLM,
            fallbackModel: OPUS,
            tools,
            stopWhen: stepCountIs(2),
            getPendingMessages: async () => [],
            silent: true,
          }),
        );
        return execute.mock.calls.length;
      }

      const throttled = await toolRuns(true);
      expect(throttled).toBeLessThanOrEqual(2);
      expect(throttled).toBe(await toolRuns(false));
    });

    it("still yields the stream's steps when a smaller-window fallback compacts", async () => {
      mockModel(
        OPUS,
        throwing(() => rejected(429)),
      );
      let fallbackCalls = 0;
      mockModel(GLM, async (options) => {
        if (isSummary(options)) return textStream("summary");
        if (++fallbackCalls === 1) throw contextTooLong();
        return textStream("served");
      });

      const stream = streamResponse({
        prompt: "continue",
        messages: history,
        model: OPUS,
        fallbackModel: GLM,
        silent: true,
      });
      expect(await drain(stream)).toBe("served");

      await expect(stream.steps).resolves.toEqual([
        expect.objectContaining({
          response: expect.objectContaining({ modelId: GLM }),
        }),
      ]);
    });

    it("fails a throttled summary as today when no fallback is configured", async () => {
      mockModel(GLM, async (options) => {
        if (isSummary(options)) throw rejected(429);
        throw contextTooLong();
      });
      const other = mockModel(OPUS, async () => textStream("served"));

      await expect(
        drain(
          streamResponse({
            prompt: "continue",
            messages: history,
            model: GLM,
            silent: true,
          }),
        ),
      ).rejects.toThrow();
      expect(other).not.toHaveBeenCalled();
    });
  });
});

describe("generateObjectResponse fallback model", () => {
  const schema = z.object({ ok: z.boolean() });

  function objectModel(id: string, outcomes: Array<number | "ok">) {
    const doGenerate = vi.fn(async (_options: LanguageModelV3CallOptions) => {
      const next = outcomes.shift() ?? "ok";
      if (next !== "ok") throw rejected(next);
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

  it("re-sends the call after two retries and records usage against the fallback", async () => {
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
        usageRecorder: async (model) => {
          served.push(model);
        },
      }),
    ).resolves.toEqual({ ok: true });

    expect(primary).toHaveBeenCalledTimes(3);
    expect(fallback).toHaveBeenCalledTimes(1);
    expect(fallback.mock.calls[0]?.[0].providerOptions).not.toHaveProperty(
      "zai",
    );
    expect(JSON.stringify(fallback.mock.calls[0]?.[0].prompt)).not.toContain(
      "cachePoint",
    );
    expect(served).toEqual([OPUS]);
    expect(fallbackWarnings()).toHaveLength(1);
  });

  it("records usage against the primary while it serves", async () => {
    objectModel(GLM, ["ok"]);
    const served: string[] = [];

    await generateObjectResponse({
      model: GLM,
      fallbackModel: OPUS,
      schema,
      prompt: "p",
      usageRecorder: async (model) => {
        served.push(model);
      },
    });

    expect(served).toEqual([GLM]);
  });

  it.each([
    400, 401, 403,
  ])("fails a %i as today without switching", async (status) => {
    const primary = objectModel(GLM, [status]);
    const fallback = objectModel(OPUS, ["ok"]);

    await expect(
      generateObjectResponse({
        model: GLM,
        fallbackModel: OPUS,
        schema,
        prompt: "p",
      }),
    ).rejects.toThrow(`provider returned ${status}`);

    expect(primary).toHaveBeenCalledTimes(1);
    expect(fallback).not.toHaveBeenCalled();
  });
});
