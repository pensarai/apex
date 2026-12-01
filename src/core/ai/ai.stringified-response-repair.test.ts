import type {
  LanguageModelV3CallOptions,
  LanguageModelV3StreamPart,
} from "@ai-sdk/provider";
import { stepCountIs } from "ai";
import { expect, it, vi } from "vitest";
import { z } from "zod";
import { streamResponse } from "./ai";

const usage = {
  inputTokens: { total: 1, noCache: 1, cacheRead: 0, cacheWrite: 0 },
  outputTokens: { total: 1, text: 1, reasoning: 0 },
};

it("decodes a stringified response result in code, with no model repair call", async () => {
  const primary: LanguageModelV3CallOptions[] = [];
  const repairs: LanguageModelV3CallOptions[] = [];
  const execute = vi.fn(async (_input: unknown) => "ok");
  const result = streamResponse({
    model: "global.anthropic.claude-opus-4-6-v1",
    silent: true,
    prompt: "Synthetic fixture",
    stopWhen: stepCountIs(2),
    authConfig: {
      bedrock: { apiKey: "test-key", region: "us-east-1" },
      anthropicAPIKey: "test",
      openAiAPIKey: "test",
      openRouterAPIKey: "test",
    },
    tools: {
      response: {
        inputSchema: z.object({
          result: z.object({
            summary: z.string().transform((s) => `checked: ${s}`),
          }),
        }),
        execute,
      },
    },
    languageModelMiddleware: {
      specificationVersion: "v3",
      wrapStream: async ({ params }) => {
        primary.push(params);
        const parts: LanguageModelV3StreamPart[] =
          primary.length === 1
            ? [
                {
                  type: "tool-call",
                  toolCallId: "response",
                  toolName: "response",
                  input: JSON.stringify({
                    result: JSON.stringify({ summary: "re-verified secure" }),
                  }),
                },
              ]
            : [];
        parts.push({
          type: "finish",
          finishReason: {
            unified: primary.length === 1 ? "tool-calls" : "stop",
            raw: undefined,
          },
          usage,
        });
        return {
          stream: new ReadableStream({
            start(c) {
              for (const p of parts) c.enqueue(p);
              c.close();
            },
          }),
        };
      },
      wrapGenerate: async ({ params }) => {
        repairs.push(params);
        throw new Error("model repair must not run");
      },
    },
  });
  for await (const _ of result.fullStream) {
  }
  await result.text;

  expect(repairs).toHaveLength(0);
  expect(execute).toHaveBeenCalledTimes(1);
  expect(execute.mock.calls[0]?.[0]).toEqual({
    result: { summary: "checked: re-verified secure" },
  });
});
