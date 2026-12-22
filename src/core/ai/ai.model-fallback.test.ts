import { crc32 } from "node:zlib";
import { createAmazonBedrock } from "@ai-sdk/amazon-bedrock";
import { createOpenAI } from "@ai-sdk/openai";
import type {
  LanguageModelV3CallOptions,
  LanguageModelV3Content,
  LanguageModelV3GenerateResult,
  LanguageModelV3Prompt,
  LanguageModelV3StreamPart,
  LanguageModelV3StreamResult,
} from "@ai-sdk/provider";
import {
  APICallError,
  generateText,
  type ModelMessage,
  RetryError,
  type StepResult,
  simulateReadableStream,
  stepCountIs,
  type ToolSet,
  wrapLanguageModel,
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
const { restoreModelFallback, withModelFallback } = await import(
  "./modelFallback"
);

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

/** One AWS event-stream frame, as Bedrock's converse-stream sends it. */
function bedrockEvent(type: string, body: unknown): Buffer {
  const headers = Buffer.concat(
    Object.entries({ ":message-type": "event", ":event-type": type }).flatMap(
      ([name, value]) => {
        const length = Buffer.alloc(2);
        length.writeUInt16BE(value.length);
        return [
          Buffer.from([name.length]),
          Buffer.from(name),
          Buffer.from([7]),
          length,
          Buffer.from(value),
        ];
      },
    ),
  );
  const payload = Buffer.from(JSON.stringify(body));
  const checksum = (bytes: Buffer) => {
    const out = Buffer.alloc(4);
    out.writeUInt32BE(crc32(bytes));
    return out;
  };
  const prelude = Buffer.alloc(8);
  prelude.writeUInt32BE(headers.length + payload.length + 16, 0);
  prelude.writeUInt32BE(headers.length, 4);
  const message = Buffer.concat([prelude, checksum(prelude), headers, payload]);
  return Buffer.concat([message, checksum(message)]);
}

/** The real Bedrock adapter over a stubbed HTTP response. */
function bedrockModel(id: string, respond: (body: string) => Response) {
  return createAmazonBedrock({
    apiKey: "synthetic-key",
    region: "us-east-1",
    fetch: Object.assign(
      async (_url: RequestInfo | URL, init?: RequestInit) =>
        respond(String(init?.body)),
      { preconnect: () => {} },
    ),
  })(id);
}

async function* partsOf(stream: ReadableStream<LanguageModelV3StreamPart>) {
  const reader = stream.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return;
    yield value;
  }
}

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
  vi.unstubAllGlobals();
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

    // The status outranks the message in the stream's own retries too.
    expect(primary).toHaveBeenCalledTimes(1);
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

  describe("an error wrapped by the SDK or another layer", () => {
    const wrappers: Array<[string, (error: Error) => Error]> = [
      [
        "a RetryError",
        (error) =>
          new RetryError({
            message: `Failed after 3 attempts. Last error: ${error.message}`,
            reason: "maxRetriesExceeded",
            errors: [rejected(429), error],
          }),
      ],
      ["a cause", (error) => new Error(error.message, { cause: error })],
    ];

    it.each(
      wrappers,
    )("is a rate limit, not a context overflow, when %s holds a 429", async (_, wrap) => {
      const primary = mockModel(
        GLM,
        throwing(() =>
          wrap(
            rejected(
              429,
              "Too many tokens: input token limit per minute exceeded",
            ),
          ),
        ),
      );
      const fallback = mockModel(OPUS, async () => textStream("served"));

      const text = await drain(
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
        }),
      );

      expect(text).toBe("served");
      expect(primary).toHaveBeenCalledTimes(3);
      expect(primary.mock.calls.filter(([call]) => isSummary(call))).toEqual(
        [],
      );
      expect(fallback.mock.calls.filter(([call]) => isSummary(call))).toEqual(
        [],
      );
    });

    it.each(
      wrappers,
    )("is never retried or switched when %s holds a terminal 403", async (_, wrap) => {
      const denied = Object.assign(
        new Error("Too many requests, please wait before trying again"),
        { name: "AccessDeniedException", $metadata: { httpStatusCode: 403 } },
      );
      const primary = mockModel(
        GLM,
        throwing(() => wrap(denied)),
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
      ).rejects.toThrow("please wait");

      expect(primary).toHaveBeenCalledTimes(1);
      expect(fallback).not.toHaveBeenCalled();
      expect(fallbackWarnings()).toEqual([]);
    });

    it.each([
      ["unwrapped", (error: Error) => error] as const,
      ...wrappers,
    ])("is never summarized or retried when a terminal 403 (%s) mentions a token limit", async (_, wrap) => {
      const denied = new APICallError({
        message: "Request denied: token limit for this key exceeded",
        url: "https://example.test",
        requestBodyValues: {},
        statusCode: 403,
        isRetryable: false,
      });
      const primary = mockModel(
        GLM,
        throwing(() => wrap(denied)),
      );
      const fallback = mockModel(OPUS, async () => textStream("served"));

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
            fallbackModel: OPUS,
            silent: true,
          }),
        ),
      ).rejects.toThrow("token limit");

      expect(primary).toHaveBeenCalledTimes(1);
      expect(fallback).not.toHaveBeenCalled();
    });
  });

  it("switches after Bedrock streams a throttle as its first event on three calls", async () => {
    let requests = 0;
    const bedrock = bedrockModel(GLM, () => {
      requests++;
      return new Response(
        new Uint8Array(
          bedrockEvent("throttlingException", {
            message: "Too many tokens, please wait before trying again.",
          }),
        ),
      );
    });
    mockModel(GLM, async (options) => bedrock.doStream(options));
    const fallback = mockModel(OPUS, async () => textStream("served"));

    expect(
      await drain(
        streamResponse({
          prompt: "p",
          model: GLM,
          fallbackModel: OPUS,
          silent: true,
        }),
      ),
    ).toBe("served");

    expect(requests).toBe(3);
    expect(fallback).toHaveBeenCalledTimes(1);
    expect(fallbackWarnings()).toHaveLength(1);
  });

  it("retries the primary after a single throttle streamed before any output", async () => {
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

  it("repairs a tool call on the fallback with the fallback's repair reasoning", async () => {
    mockModel(
      GLM,
      throwing(() => rejected(429)),
    );
    let streams = 0;
    const fallbackStream = vi.fn(
      async (_options: LanguageModelV3CallOptions) =>
        ++streams === 1
          ? streamOf([
              {
                type: "tool-call",
                toolCallId: "tc_bad",
                toolName: "probe",
                input: JSON.stringify({ target: 1 }),
              },
              {
                type: "finish",
                finishReason: { unified: "tool-calls", raw: "tool_use" },
                usage,
              },
            ])
          : textStream("done"),
    );
    const repairs: LanguageModelV3CallOptions[] = [];
    models.set(
      OPUS,
      new MockLanguageModelV3({
        modelId: OPUS,
        doStream: fallbackStream,
        doGenerate: async (options) => {
          repairs.push(options);
          return {
            content: [{ type: "text", text: JSON.stringify({ target: "a" }) }],
            finishReason: { unified: "stop", raw: "stop" },
            usage,
            warnings: [],
          };
        },
      }),
    );
    const { execute, tools } = probeTool();
    const recorded: string[] = [];

    await drain(
      streamResponse({
        prompt: "p",
        model: GLM,
        fallbackModel: OPUS,
        reasoning: "high",
        tools,
        stopWhen: stepCountIs(3),
        silent: true,
        usageRecorder: async (model) => {
          recorded.push(model);
        },
      }),
    );

    expect(fallbackStream.mock.calls[0]?.[0].providerOptions).toMatchObject({
      bedrock: { reasoningConfig: { maxReasoningEffort: "high" } },
    });
    expect(repairs).toHaveLength(1);
    expect(repairs[0]?.providerOptions).toMatchObject({
      bedrock: { reasoningConfig: { type: "disabled" } },
    });
    expect(repairs[0]?.providerOptions).not.toHaveProperty("apexModelFallback");
    expect(execute).toHaveBeenCalledWith({ target: "a" }, expect.anything());
    // The step, its repair and the next step, each served by the fallback.
    expect(recorded).toEqual([OPUS, OPUS, OPUS]);
  });

  it("waits as long as a Pro fallback needs, from the switch", async () => {
    const PRO = "gpt-5.5-pro";
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"] });
    try {
      mockModel(
        GLM,
        throwing(() => rejected(429)),
      );
      const fallback = mockModel(PRO, async () => ({
        stream: new ReadableStream<LanguageModelV3StreamPart>({
          start(controller) {
            // Pro sends nothing while it reasons.
            setTimeout(() => {
              controller.enqueue({ type: "text-start", id: "t0" });
              controller.enqueue({
                type: "text-delta",
                id: "t0",
                delta: "served",
              });
              controller.enqueue({ type: "text-end", id: "t0" });
              controller.enqueue({
                type: "finish",
                finishReason: { unified: "stop", raw: "stop" },
                usage,
              });
              controller.close();
            }, 10 * 60_000);
          },
        }),
      }));

      const text = drain(
        streamResponse({
          prompt: "p",
          model: GLM,
          fallbackModel: PRO,
          silent: true,
        }),
      );
      await vi.advanceTimersByTimeAsync(11 * 60_000);

      expect(fallback).toHaveBeenCalledTimes(1);
      expect(await text).toBe("served");
    } finally {
      vi.useRealTimers();
    }
  });

  it("keeps a signature streamed before the end of its reasoning block", async () => {
    let calls = 0;
    const primary = mockModel(OPUS, async () =>
      ++calls === 1
        ? streamOf([
            { type: "reasoning-start", id: "r0" },
            {
              type: "reasoning-delta",
              id: "r0",
              delta: "thinking",
              providerMetadata: { bedrock: { signature: "sig-1" } },
            },
            { type: "reasoning-end", id: "r0" },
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
          ])
        : textStream("done"),
    );
    const { tools } = probeTool();

    await drain(
      streamResponse({
        prompt: "p",
        model: OPUS,
        fallbackModel: GLM,
        tools,
        stopWhen: stepCountIs(3),
        silent: true,
      }),
    );

    expect(JSON.stringify(primary.mock.calls[1]?.[0].prompt)).toContain(
      "sig-1",
    );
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
      // The summary's call, then the step it resumed.
      expect(recorded).toEqual([OPUS, OPUS]);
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

    it("never runs more tools than the step limit when the overflow arrives after the stream opened", async () => {
      async function toolRuns(throttleSummary: boolean) {
        models.clear();
        let mainCalls = 0;
        mockModel(GLM, async (options) => {
          if (isSummary(options)) {
            if (throttleSummary) throw rejected(429);
            return textStream("summary");
          }
          if (++mainCalls === 2)
            return streamOf([
              { type: "stream-start", warnings: [] },
              { type: "error", error: contextTooLong() },
            ]);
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

  it("treats a 429 that mentions a token limit as a rate limit, not a context overflow", async () => {
    const tokenLimit = () =>
      rejected(429, "Rate limit exceeded: token limit per minute reached");
    const primary = vi.fn(async (_options: LanguageModelV3CallOptions) => {
      throw tokenLimit();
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
      }),
    ).resolves.toEqual({ ok: true });

    expect(primary).toHaveBeenCalledTimes(3);
    expect(fallback).toHaveBeenCalledTimes(1);
  });

  it("fails a spend limit as today, whatever its status", async () => {
    const spendLimit = Object.assign(
      rejected(429, "Monthly spend limit reached"),
      { code: "PENSAR_SPEND_LIMIT_EXCEEDED" },
    );
    const primary = vi.fn(async (_options: LanguageModelV3CallOptions) => {
      throw spendLimit;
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
      }),
    ).rejects.toThrow("Monthly spend limit reached");

    expect(primary).toHaveBeenCalledTimes(1);
    expect(fallback).not.toHaveBeenCalled();
  });

  it("fails output that does not match the schema after one call, whatever it says", async () => {
    const primary = vi.fn(async (_options: LanguageModelV3CallOptions) => ({
      content: [
        {
          type: "text" as const,
          text: JSON.stringify({ ok: "missing rate limit on login" }),
        },
      ],
      finishReason: { unified: "stop" as const, raw: "stop" },
      usage,
      warnings: [],
    }));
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
      }),
    ).rejects.toThrow("No object generated");

    expect(primary).toHaveBeenCalledTimes(1);
    expect(fallback).not.toHaveBeenCalled();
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

describe("withModelFallback", () => {
  const call = (
    overrides: Partial<LanguageModelV3CallOptions> = {},
  ): LanguageModelV3CallOptions => ({
    prompt: [{ role: "user", content: [{ type: "text", text: "p" }] }],
    ...overrides,
  });
  const generated = (
    content: LanguageModelV3Content[] = [],
  ): LanguageModelV3GenerateResult => ({
    content: [...content, { type: "text", text: "ok" }],
    finishReason: { unified: "stop", raw: "stop" },
    usage,
    warnings: [],
  });

  function wrapped(
    outcomes: Array<number | [number, string] | "ok">,
    options: { workspaceId?: string } = {},
  ) {
    const primary = vi.fn(async (_options: LanguageModelV3CallOptions) => {
      const next = outcomes.shift() ?? "ok";
      if (next === "ok") return generated();
      throw Array.isArray(next) ? rejected(...next) : rejected(next);
    });
    const fallback = vi.fn(async (_options: LanguageModelV3CallOptions) =>
      generated(),
    );
    const model = withModelFallback(
      new MockLanguageModelV3({ modelId: GLM, doGenerate: primary }),
      {
        primaryModel: GLM,
        fallbackModel: OPUS,
        createFallbackLanguageModel: () =>
          new MockLanguageModelV3({ modelId: OPUS, doGenerate: fallback }),
        ...options,
      },
    );
    const send = async (overrides?: Partial<LanguageModelV3CallOptions>) => {
      try {
        return (await model.doGenerate(call(overrides))).response?.modelId;
      } catch {
        return "failed";
      }
    };
    return { model, primary, fallback, send };
  }

  it("switches only after consecutive throttles: any other failure restarts the count", async () => {
    const { fallback, send } = wrapped([429, 500, 429, 429, "ok"]);

    for (let i = 0; i < 5; i++) await send();

    expect(fallback).not.toHaveBeenCalled();
  });

  it("does not switch when throttles alternate with a 403 that says please wait", async () => {
    const pleaseWait: [number, string] = [
      403,
      "Too many requests, please wait before trying again",
    ];
    const { fallback, send } = wrapped([
      429,
      pleaseWait,
      429,
      pleaseWait,
      429,
      "ok",
    ]);

    for (let i = 0; i < 6; i++) await send();

    expect(fallback).not.toHaveBeenCalled();
  });

  it("restarts the count after a cancelled call", async () => {
    const { fallback, send } = wrapped([429, 429, 429, 429, "ok"]);
    const cancelled = new AbortController();
    cancelled.abort();

    await send();
    await send({ abortSignal: cancelled.signal });
    await send();
    await send();
    expect(fallback).not.toHaveBeenCalled();
    expect(await send()).toBe(GLM);
  });

  describe("a throttle inside the stream", () => {
    const throttle = { type: "error" as const, error: rejected(429) };
    const finish: LanguageModelV3StreamPart = {
      type: "finish",
      finishReason: { unified: "error", raw: undefined },
      usage,
    };

    /** The model that served each call, one per scripted primary stream. */
    async function serving(streams: LanguageModelV3StreamPart[][]) {
      const model = withModelFallback(
        new MockLanguageModelV3({
          modelId: GLM,
          doStream: async () => streamOf(streams.shift() ?? []),
        }),
        {
          primaryModel: GLM,
          fallbackModel: OPUS,
          createFallbackLanguageModel: () =>
            new MockLanguageModelV3({
              modelId: OPUS,
              doStream: async () => textStream("fallback"),
            }),
        },
      );
      const served: unknown[] = [];
      for (let calls = streams.length; calls > 0; calls--) {
        const { stream } = await model.doStream(call());
        for await (const part of partsOf(stream))
          if (part.type === "response-metadata") served.push(part.modelId);
      }
      return served;
    }

    it("counts when only reasoning came before it", async () => {
      const throttled: LanguageModelV3StreamPart[] = [
        { type: "stream-start", warnings: [] },
        { type: "reasoning-start", id: "r" },
        { type: "reasoning-delta", id: "r", delta: "thinking" },
        throttle,
        finish,
      ];
      expect(
        await serving([throttled, throttled, throttled, throttled]),
      ).toEqual([GLM, GLM, GLM, OPUS]);
    });

    it.each<[string, LanguageModelV3StreamPart]>([
      ["text", { type: "text-delta", id: "t", delta: "partial" }],
      [
        "a tool call",
        { type: "tool-call", toolCallId: "tc", toolName: "probe", input: "{}" },
      ],
    ])("never counts after %s, and restarts the count", async (_, output) => {
      const early = [throttle, finish];
      const late = [output, throttle, finish];
      expect(
        await serving([early, early, late, late, late, early, early, early]),
      ).toEqual([GLM, GLM, GLM, GLM, GLM, GLM, GLM, GLM]);
    });
  });

  it("downloads an image URL only the primary accepts", async () => {
    const png = Buffer.from("89504e470d0a1a0a0000000d49484452", "hex");
    const imageUrl = "https://images.example.test/shot";
    const download = vi.fn(async () => new Response(png));
    vi.stubGlobal("fetch", download);
    const primaryBodies: string[] = [];
    const fallbackBodies: string[] = [];
    const openai = createOpenAI({
      apiKey: "synthetic-key",
      fetch: Object.assign(
        async (_url: RequestInfo | URL, init?: RequestInit) => {
          primaryBodies.push(String(init?.body));
          return Response.json(
            { error: { message: "rate limited", type: "rate_limit" } },
            { status: 429, headers: { "retry-after-ms": "0" } },
          );
        },
        { preconnect: () => {} },
      ),
    })("gpt-5.4");
    const model = withModelFallback(openai, {
      primaryModel: "gpt-5.4",
      fallbackModel: OPUS,
      createFallbackLanguageModel: () =>
        bedrockModel(OPUS, (body) => {
          fallbackBodies.push(body);
          return Response.json({
            output: {
              message: { role: "assistant", content: [{ text: "ok" }] },
            },
            stopReason: "end_turn",
            usage: { inputTokens: 1, outputTokens: 1, totalTokens: 2 },
          });
        }),
    });

    const { text } = await generateText({
      model,
      maxRetries: 2,
      messages: [
        {
          role: "user",
          content: [
            { type: "text", text: "What is this?" },
            { type: "image", image: new URL(imageUrl) },
          ],
        },
      ],
    });

    expect(text).toBe("ok");
    expect(primaryBodies).toHaveLength(3);
    expect(primaryBodies[0]).toContain(imageUrl);
    expect(download).toHaveBeenCalledTimes(1);
    expect(JSON.parse(fallbackBodies[0] ?? "").messages[0].content[1]).toEqual({
      image: { format: "png", source: { bytes: png.toString("base64") } },
    });
  });

  it("logs the host's workspace with the switch", async () => {
    const { send } = wrapped([429, 429, 429], { workspaceId: "ws_trusted" });

    for (let i = 0; i < 3; i++) await send();

    expect(fallbackWarnings()).toEqual([
      expect.objectContaining({ workspaceId: "ws_trusted" }),
    ]);
  });

  describe("a host replaying recorded responses", () => {
    /** Replays recorded responses without calling the model, the way a durable runtime does after a restart. */
    function replaying(model: ReturnType<typeof wrapped>["model"]) {
      const recorded: LanguageModelV3GenerateResult[] = [
        { ...generated(), response: { modelId: OPUS } },
      ];
      return wrapLanguageModel({
        model,
        middleware: {
          specificationVersion: "v3",
          wrapGenerate: async ({ doGenerate, model }) => {
            const replay = recorded.shift();
            if (!replay) return doGenerate();
            restoreModelFallback(model, replay.response?.modelId);
            return replay;
          },
        },
      });
    }

    it("restores a switch the replayed responses record", async () => {
      const { model, primary, fallback } = wrapped(["ok"]);
      const host = replaying(model);

      await host.doGenerate(call());
      const live = await host.doGenerate(call());

      expect(live.response?.modelId).toBe(OPUS);
      expect(primary).not.toHaveBeenCalled();
      expect(fallback).toHaveBeenCalledTimes(1);
      expect(fallbackWarnings()).toEqual([]);
    });

    it("stays on the primary when the replayed response was the primary's", async () => {
      const { model, fallback } = wrapped(["ok"]);

      restoreModelFallback(model, GLM);

      expect((await model.doGenerate(call())).response?.modelId).toBe(GLM);
      expect(fallback).not.toHaveBeenCalled();
    });
  });

  it("waits for the provider stream's cancellation and surfaces its failure", async () => {
    let finishCleanup: (() => void) | undefined;
    const cleanup = new Promise<void>((resolve) => {
      finishCleanup = resolve;
    });
    const doStream = async (): Promise<LanguageModelV3StreamResult> => ({
      stream: new ReadableStream<LanguageModelV3StreamPart>({
        async cancel() {
          await cleanup;
          throw new Error("provider stream cleanup failed");
        },
      }),
    });
    const model = withModelFallback(
      new MockLanguageModelV3({ modelId: GLM, doStream }),
      { primaryModel: GLM, fallbackModel: OPUS },
    );
    const { stream } = await model.doStream(call());

    let settled = false;
    const cancelled = stream.cancel("stalled").finally(() => {
      settled = true;
    });
    await new Promise((resolve) => setImmediate(resolve));
    expect(settled).toBe(false);

    finishCleanup?.();
    await expect(cancelled).rejects.toThrow("provider stream cleanup failed");
  });

  describe("reasoning each model writes", () => {
    const signed = (text: string, signature: string) => ({
      type: "reasoning" as const,
      text,
      providerMetadata: { bedrock: { signature } },
    });

    it("is sent back to the model that wrote it and to no other", async () => {
      const { model, primary, fallback } = wrapped([429, 429, 429]);
      primary.mockImplementationOnce(async () =>
        generated([signed("glm thoughts", "glm-sig")]),
      );
      fallback.mockImplementationOnce(async () =>
        generated([signed("opus thoughts", "opus-sig")]),
      );
      const history: LanguageModelV3Prompt = [
        { role: "user", content: [{ type: "text", text: "p" }] },
      ];
      const reply = async () => {
        try {
          const { content } = await model.doGenerate({ prompt: history });
          history.push({
            role: "assistant",
            content: content.flatMap((part) =>
              part.type === "reasoning" || part.type === "text"
                ? [
                    {
                      type: part.type,
                      text: part.text,
                      providerOptions: part.providerMetadata,
                    },
                  ]
                : [],
            ),
          });
        } catch {
          // a throttled call; the caller retries
        }
      };

      for (let i = 0; i < 5; i++) await reply();

      const sentTo = (calls: typeof primary.mock.calls) =>
        JSON.stringify(calls.at(-1)?.[0].prompt);
      expect(sentTo(primary.mock.calls)).toContain("glm-sig");
      expect(sentTo(fallback.mock.calls)).not.toContain("glm-sig");
      expect(sentTo(fallback.mock.calls)).toContain("opus-sig");
      expect(sentTo(fallback.mock.calls)).not.toContain("apexModelFallback");
      expect(fallback).toHaveBeenCalledTimes(2);

      // The next turn starts on the primary, with the fallback's reasoning removed.
      const nextTurn = withModelFallback(
        new MockLanguageModelV3({ modelId: GLM, doGenerate: primary }),
        { primaryModel: GLM, fallbackModel: OPUS },
      );
      await nextTurn.doGenerate({ prompt: history });
      expect(sentTo(primary.mock.calls)).toContain("glm-sig");
      expect(sentTo(primary.mock.calls)).not.toContain("opus-sig");
    });
  });
});
