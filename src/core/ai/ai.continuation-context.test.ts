import type { LanguageModelV3StreamPart } from "@ai-sdk/provider";
import { type ModelMessage, simulateReadableStream, stepCountIs } from "ai";
import { MockLanguageModelV3 } from "ai/test";
import { expect, it, vi } from "vitest";
import { PendingFindings } from "../agents/offSecAgent/tools/pendingFindings";

const state: { model?: MockLanguageModelV3 } = {};
vi.mock("./utils", async () => ({
  ...(await vi.importActual<typeof import("./utils")>("./utils")),
  getProviderModel: () => state.model,
}));
const { streamResponse } = await import("./ai");

const text = (delta: string): LanguageModelV3StreamPart[] => [
  { type: "stream-start", warnings: [] },
  { type: "text-start", id: "t" },
  { type: "text-delta", id: "t", delta },
  { type: "text-end", id: "t" },
  {
    type: "finish",
    finishReason: { unified: "stop", raw: "stop" },
    usage: {
      inputTokens: { total: 1, noCache: 1, cacheRead: 0, cacheWrite: 0 },
      outputTokens: { total: 1, text: 1, reasoning: undefined },
    },
  },
];

it("restores pending candidate findings in the prompt a compaction resumes with", async () => {
  const pending = new PendingFindings();
  pending.record({
    title: "IDOR on POST /orders/42",
    endpoint: "https://example.com/orders/42",
    evidence: "Order 42 belongs to tenant A and was returned to tenant B.",
    pocType: "http",
    pocRequests: [
      {
        method: "POST",
        url: "https://example.com/orders/42?expand=owner",
        headers: { "X-Tenant": "tenant-b" },
        body: '{"include":"owner"}',
        expectStatus: 200,
      },
    ],
    failureReason: "POC exited with code 1. Review the output.",
  });

  // The summary model drops every candidate detail, as a lossy summary can.
  state.model = new MockLanguageModelV3({
    provider: "mock",
    modelId: "m",
    doStream: async () => ({
      stream: simulateReadableStream({ chunks: text("tested some endpoints") }),
    }),
  });
  const prepared: ModelMessage[][] = [];
  const result = streamResponse({
    prompt: "Pentest https://example.com",
    messages: [
      { role: "user", content: "go" },
      { role: "assistant", content: "p".repeat(100_000) },
      { role: "user", content: "continue" },
    ],
    model: "custom:fx:m",
    tools: {},
    stopWhen: stepCountIs(5),
    silent: true,
    authConfig: {
      customProviders: {
        fx: {
          baseUrl: "https://example.invalid/v1",
          models: [{ id: "m", contextLength: 20_000, maxOutputTokens: 2_000 }],
        },
      },
    },
    onContextPrepared: ({ messages }: { messages: ModelMessage[] }) =>
      prepared.push(messages),
    getContinuationContext: () => pending.formatForContinuation(),
  } as unknown as Parameters<typeof streamResponse>[0]);
  for await (const _ of result.fullStream) {
    // drain
  }

  const resumed = JSON.stringify(prepared[0]);
  expect(resumed).toContain("tested some endpoints");
  expect(resumed).not.toContain("p".repeat(1_000));
  const resumedPrompt = prepared[0][0].content as string;
  expect(resumedPrompt).toContain("Pending candidate findings");
  expect(resumedPrompt).toContain("IDOR on POST /orders/42");
  expect(resumedPrompt).toContain('"method": "POST"');
  expect(resumedPrompt).toContain("https://example.com/orders/42?expand=owner");
  expect(resumedPrompt).toContain('"X-Tenant": "tenant-b"');
  expect(resumedPrompt).toContain('{\\"include\\":\\"owner\\"}');
  expect(resumedPrompt).toContain("POC exited with code 1. Review the output.");
});
