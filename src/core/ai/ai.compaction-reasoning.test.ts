import type { LanguageModelV3StreamPart } from "@ai-sdk/provider";
import {
  type ModelMessage,
  simulateReadableStream,
  tool,
  wrapLanguageModel,
} from "ai";
import { MockLanguageModelV3 } from "ai/test";
import { afterEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";
import type { StreamResponseOpts } from "./ai";
import {
  CompactionRejectedError,
  createSummarizationStream,
  getProviderModel,
} from "./utils";

const model = "global.anthropic.claude-opus-4-6-v1";
const authConfig = { bedrock: { apiKey: "fixture", region: "us-east-1" } };
const usage = {
  inputTokens: { total: 10, noCache: 10, cacheRead: 0, cacheWrite: 0 },
  outputTokens: { total: 1, text: 1, reasoning: undefined },
};

function toolStep(id: string, result: string): ModelMessage[] {
  return [
    {
      role: "assistant",
      content: [
        {
          type: "reasoning",
          text: `thinking-${id}`,
          providerOptions: { bedrock: { signature: `signature-${id}` } },
        },
        {
          type: "reasoning",
          text: "",
          providerOptions: { bedrock: { redactedData: `redacted-${id}` } },
        },
        { type: "tool-call", toolCallId: id, toolName: "lookup", input: {} },
      ],
    },
    {
      role: "tool",
      content: [
        {
          type: "tool-result",
          toolCallId: id,
          toolName: "lookup",
          output: { type: "text", value: result },
        },
      ],
    },
  ];
}

function textResponse(text: string): LanguageModelV3StreamPart[] {
  return [
    { type: "text-start", id: "text" },
    { type: "text-delta", id: "text", delta: text },
    { type: "text-end", id: "text" },
    {
      type: "finish",
      finishReason: { unified: "stop", raw: "end_turn" },
      usage,
    },
  ];
}

afterEach(() => vi.unstubAllGlobals());

describe("tool-free compaction with signed Bedrock reasoning", () => {
  it.each([
    "retry",
    "initial",
  ] as const)("summarizes tool evidence without replaying signed history (%s)", async (mode) => {
    const bodies: string[] = [];
    const fetchMock = vi.fn(
      async (_url: RequestInfo | URL, init?: RequestInit) => {
        const body = String(init?.body);
        bodies.push(body);
        if (!JSON.parse(body).toolConfig && body.includes("reasoningContent")) {
          return Response.json(
            {
              message:
                "The model returned the following errors: thinking or redacted_thinking blocks in the latest assistant message cannot be modified.",
            },
            { status: 400 },
          );
        }
        return new Response(new Uint8Array());
      },
    );
    vi.stubGlobal("fetch", fetchMock);
    const provider = wrapLanguageModel({
      model: getProviderModel(model, authConfig),
      middleware: {
        specificationVersion: "v3",
        wrapStream: async ({ doStream, params }) => {
          const response = await doStream();
          await response.stream.cancel();
          const chunks: LanguageModelV3StreamPart[] =
            params.toolChoice?.type === "auto"
              ? [
                  {
                    type: "tool-call",
                    toolCallId: "summary-tool",
                    toolName: "lookup",
                    input: "{}",
                  },
                  {
                    type: "finish",
                    finishReason: { unified: "tool-calls", raw: "tool_use" },
                    usage,
                  },
                ]
              : textResponse("fixture summary");
          return { ...response, stream: simulateReadableStream({ chunks }) };
        },
      },
    });
    const message: ModelMessage = { role: "user", content: "Original request" };
    const pinned = toolStep("pending", "unread result");
    const messages = [
      message,
      ...toolStep("first", "first kept result"),
      ...toolStep("second", "second kept result"),
      ...pinned,
    ];
    const execute = vi.fn(() => "must not run");
    const resumedPrompts: unknown[] = [];
    const onSummarized = vi.fn();
    const opts: StreamResponseOpts = {
      harness: "general",
      model,
      authConfig,
      prompt: "Original request",
      tools: { lookup: tool({ inputSchema: z.object({}), execute }) },
      toolChoice: mode === "initial" ? "none" : "auto",
      onSummarized,
      silent: true,
      languageModelMiddleware: {
        specificationVersion: "v3",
        wrapStream: async ({ params }) => {
          resumedPrompts.push(params.prompt);
          return {
            stream: simulateReadableStream({
              chunks: textResponse("continued"),
            }),
          };
        },
      },
    };
    const result = createSummarizationStream(messages, opts, provider);
    for await (const _part of result.fullStream) {
      // Drain through summary and continuation.
    }

    expect(bodies).toHaveLength(mode === "retry" ? 2 : 1);
    if (mode === "retry") expect(bodies[0]).toContain("signature-first");
    const summarized = bodies.at(-1) ?? "";
    expect(summarized).not.toMatch(
      /reasoningContent|signature-first|redacted-first|toolUse|toolResult|toolConfig|unread result/,
    );
    expect(summarized).toContain("first kept result");
    expect(summarized).toContain("second kept result");
    expect(execute).not.toHaveBeenCalled();
    expect(onSummarized).toHaveBeenCalledWith(
      expect.objectContaining({
        summary: "fixture summary",
        pinnedToolCallIds: ["pending"],
      }),
    );
    expect(JSON.stringify(resumedPrompts)).toContain("signature-pending");
    expect(JSON.stringify(resumedPrompts)).toContain("unread result");
    expect(await result.text).toBe("continued");
  });

  it("falls back to tool-free transcript when Bedrock rejects signed thinking blocks on the initial request", async () => {
    const bodies: string[] = [];
    const fetchMock = vi.fn(
      async (_url: RequestInfo | URL, init?: RequestInit) => {
        const body = String(init?.body);
        bodies.push(body);
        if (body.includes("reasoningContent")) {
          return Response.json(
            {
              message:
                "The model returned the following errors: messages.1.content.1: `thinking` or `redacted_thinking` blocks in the latest assistant message cannot be modified.",
            },
            { status: 400 },
          );
        }
        return new Response(new Uint8Array());
      },
    );
    vi.stubGlobal("fetch", fetchMock);
    const provider = wrapLanguageModel({
      model: getProviderModel(model, authConfig),
      middleware: {
        specificationVersion: "v3",
        wrapStream: async ({ doStream }) => {
          const response = await doStream();
          await response.stream.cancel();
          return {
            ...response,
            stream: simulateReadableStream({
              chunks: textResponse("fallback summary"),
            }),
          };
        },
      },
    });
    const messages: ModelMessage[] = [
      { role: "user", content: "Original request" },
      ...toolStep("first", "first kept result"),
      ...toolStep("pending", "unread result"),
    ];
    const onSummarized = vi.fn();
    const opts: StreamResponseOpts = {
      harness: "general",
      model,
      authConfig,
      prompt: "Original request",
      tools: { lookup: tool({ inputSchema: z.object({}), execute: vi.fn() }) },
      toolChoice: "auto",
      onSummarized,
      silent: true,
      languageModelMiddleware: {
        specificationVersion: "v3",
        wrapStream: async () => ({
          stream: simulateReadableStream({
            chunks: textResponse("continued after fallback"),
          }),
        }),
      },
    };
    const result = createSummarizationStream(messages, opts, provider);
    for await (const _part of result.fullStream) {
      // Drain through summary fallback and continuation.
    }

    expect(bodies).toHaveLength(2);
    expect(bodies[0]).toContain("reasoningContent");
    expect(bodies[1]).not.toMatch(
      /reasoningContent|signature-first|redacted-first|toolConfig/,
    );
    expect(bodies[1]).toContain("first kept result");
    expect(onSummarized).toHaveBeenCalledWith(
      expect.objectContaining({ summary: "fallback summary" }),
    );
    expect(await result.text).toBe("continued after fallback");
  });

  it("retries smaller tool-free fractions when the thinking-block fallback hits a context-length error", async () => {
    const bodies: string[] = [];
    let toolFreeAttempts = 0;
    const fetchMock = vi.fn(
      async (_url: RequestInfo | URL, init?: RequestInit) => {
        const body = String(init?.body);
        bodies.push(body);
        if (body.includes("reasoningContent")) {
          return Response.json(
            {
              message:
                "The model returned the following errors: messages.1.content.1: `thinking` or `redacted_thinking` blocks in the latest assistant message cannot be modified.",
            },
            { status: 400 },
          );
        }
        toolFreeAttempts += 1;
        if (toolFreeAttempts === 1) {
          return Response.json(
            { message: "Input is too long for requested model." },
            { status: 400 },
          );
        }
        return new Response(new Uint8Array());
      },
    );
    vi.stubGlobal("fetch", fetchMock);
    const provider = wrapLanguageModel({
      model: getProviderModel(model, authConfig),
      middleware: {
        specificationVersion: "v3",
        wrapStream: async ({ doStream }) => {
          const response = await doStream();
          await response.stream.cancel();
          return {
            ...response,
            stream: simulateReadableStream({
              chunks: textResponse("shrunk fallback summary"),
            }),
          };
        },
      },
    });
    const messages: ModelMessage[] = [
      { role: "user", content: "Original request" },
      ...toolStep("first", "first kept result"),
      ...toolStep("pending", "unread result"),
    ];
    const onSummarized = vi.fn();
    const opts: StreamResponseOpts = {
      harness: "general",
      model,
      authConfig,
      prompt: "Original request",
      tools: { lookup: tool({ inputSchema: z.object({}), execute: vi.fn() }) },
      toolChoice: "auto",
      onSummarized,
      silent: true,
      languageModelMiddleware: {
        specificationVersion: "v3",
        wrapStream: async () => ({
          stream: simulateReadableStream({
            chunks: textResponse("continued after shrunk fallback"),
          }),
        }),
      },
    };
    const result = createSummarizationStream(messages, opts, provider);
    for await (const _part of result.fullStream) {
      // Drain through thinking-block fallback, fraction retry, and continuation.
    }

    expect(bodies).toHaveLength(3);
    expect(bodies[0]).toContain("reasoningContent");
    expect(bodies[1]).not.toMatch(/reasoningContent|toolConfig/);
    expect(bodies[2]).not.toMatch(/reasoningContent|toolConfig/);
    expect(onSummarized).toHaveBeenCalledWith(
      expect.objectContaining({ summary: "shrunk fallback summary" }),
    );
    expect(await result.text).toBe("continued after shrunk fallback");
  });
});

describe("tool-free summary budget", () => {
  it.each([
    false,
    true,
  ])("keeps source evidence on a 16K model unless fixed messages exhaust the window (exhausted: %s)", async (exhausted) => {
    const doStream = vi.fn(async () => ({
      stream: simulateReadableStream({ chunks: textResponse("summary") }),
    }));
    const onSummarized = vi.fn();
    const provider = new MockLanguageModelV3({ doStream });
    const result = createSummarizationStream(
      [
        { role: "user", content: "Collect evidence" },
        ...toolStep("first", "historical tool evidence"),
        { role: "user", content: "Continue" },
      ],
      {
        model: "custom:fixture:small",
        authConfig: {
          customProviders: {
            fixture: {
              baseUrl: "https://example.invalid/v1",
              models: [
                {
                  id: "small",
                  contextLength: 16_384,
                  maxOutputTokens: 8_192,
                },
              ],
            },
          },
        },
        system: exhausted ? "x".repeat(32_768) : undefined,
        prompt: "Continue",
        onSummarized,
        silent: true,
        languageModelMiddleware: {
          specificationVersion: "v3",
          wrapStream: async () => ({
            stream: simulateReadableStream({
              chunks: textResponse("continued"),
            }),
          }),
        },
      },
      provider,
    );
    const drain = async () => {
      for await (const _part of result.fullStream) {
        // Consume the summary and continuation.
      }
    };
    if (exhausted) {
      await expect(drain()).rejects.toBeInstanceOf(CompactionRejectedError);
      expect(doStream).not.toHaveBeenCalled();
      expect(onSummarized).not.toHaveBeenCalled();
    } else {
      await drain();
      expect(JSON.stringify(provider.doStreamCalls[0]?.prompt)).toContain(
        "historical tool evidence",
      );
      expect(onSummarized).toHaveBeenCalledOnce();
    }
  });
});
