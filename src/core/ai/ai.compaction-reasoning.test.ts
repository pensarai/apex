import type { LanguageModelV3StreamPart } from "@ai-sdk/provider";
import {
  type ModelMessage,
  simulateReadableStream,
  tool,
  wrapLanguageModel,
} from "ai";
import { afterEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";
import type { StreamResponseOpts } from "./ai";
import { createSummarizationStream, getProviderModel } from "./utils";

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
});
