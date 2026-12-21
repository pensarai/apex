import type {
  LanguageModelV3GenerateResult,
  LanguageModelV3StreamPart,
} from "@ai-sdk/provider";
import { MockLanguageModelV3 } from "ai/test";
import { expect, it, vi } from "vitest";
import { z } from "zod";
import type { UsageCallbackContext, UsageRecorder } from "./ai";

const state: { model?: MockLanguageModelV3 } = {};
vi.mock("./utils", async () => ({
  ...(await vi.importActual<typeof import("./utils")>("./utils")),
  getProviderModel: () => state.model,
}));
const { runWithStepContext, streamResponse } = await import("./ai");
const usage = {
  inputTokens: { total: 13, noCache: 10, cacheRead: 1, cacheWrite: 2 },
  outputTokens: { total: 3, text: 3, reasoning: undefined },
};

it.each([
  "fresh",
  "replay",
  "no-id",
] as const)("accounts for physical repair responses independently of logical tool identity (%s)", async (mode) => {
  let physicalCalls = 0;
  let completed: LanguageModelV3GenerateResult | undefined;
  const receipts: UsageCallbackContext[] = [];
  const ledger = new Map<string, number>();
  const record: UsageRecorder = async (_model, input, _output, context) => {
    if (context?.usageKind !== "repair") return;
    if (!context.usageEventId)
      throw new Error("Auxiliary receipt is missing identity");
    receipts.push(context);
    ledger.set(context.usageEventId, input);
  };
  const execute = vi.fn(async () => "done");
  state.model = new MockLanguageModelV3({
    doGenerate: async () => {
      if (mode === "replay" && completed) return completed;
      physicalCalls++;
      completed = {
        content: [{ type: "text", text: '{"count":2}' }],
        finishReason: { unified: "stop", raw: "stop" },
        usage,
        warnings: [],
        ...(mode === "no-id"
          ? {}
          : { response: { id: `repair-response-${physicalCalls}` } }),
      };
      return completed;
    },
    doStream: async () => ({
      stream: new ReadableStream<LanguageModelV3StreamPart>({
        start(controller) {
          controller.enqueue({
            type: "tool-call",
            toolCallId: "same-tool-call",
            toolName: "count",
            input: '{"count":"invalid"}',
          });
          controller.enqueue({
            type: "finish",
            finishReason: { unified: "tool-calls", raw: "tool_use" },
            usage,
          });
          controller.close();
        },
      }),
    }),
  });
  for (let replay = 0; replay < 2; replay++) {
    await runWithStepContext(
      { sessionId: "session-repair", seedStepSeq: 4 },
      async () => {
        const stream = streamResponse({
          model: "claude-haiku-4-5",
          prompt: "Synthetic argument validation.",
          silent: true,
          usageRecorder: record,
          tools: {
            count: { inputSchema: z.object({ count: z.number() }), execute },
          },
        });
        for await (const _part of stream.fullStream) {
        }
      },
    );
  }
  expect(physicalCalls).toBe(mode === "replay" ? 1 : 2);
  expect(receipts).toHaveLength(2);
  expect(ledger.size).toBe(physicalCalls);
  expect([...ledger.values()].reduce((sum, tokens) => sum + tokens, 0)).toBe(
    13 * physicalCalls,
  );
  expect(receipts.every((context) => context.stepSeq === 4)).toBe(true);
  expect(execute).toHaveBeenCalledTimes(2);
});

it.each([
  "fresh",
  "replay",
  "no-id",
] as const)("accounts for physical summaries with identical prompts (%s)", async (mode) => {
  let physicalSummaries = 0;
  let savedSummary: LanguageModelV3StreamPart[] | undefined;
  const ledger = new Map<string, number>();
  const record: UsageRecorder = async (_model, input, _output, context) => {
    if (context?.usageKind !== "summary") return;
    if (!context.usageEventId)
      throw new Error("Summary receipt is missing identity");
    ledger.set(context.usageEventId, input);
  };
  state.model = new MockLanguageModelV3({
    doStream: async (options) => {
      const summary = JSON.stringify(options.prompt).includes(
        "Compact this conversation",
      );
      let parts = summary && mode === "replay" ? savedSummary : undefined;
      if (!parts) {
        if (summary) physicalSummaries++;
        parts = [
          ...(mode === "no-id"
            ? []
            : [
                {
                  type: "response-metadata" as const,
                  id: summary ? `summary-${physicalSummaries}` : "primary",
                  timestamp: new Date(0),
                  modelId: "fixture",
                },
              ]),
          { type: "text-start", id: "text" },
          {
            type: "text-delta",
            id: "text",
            delta: summary ? "Short summary." : "Done.",
          },
          { type: "text-end", id: "text" },
          {
            type: "finish",
            finishReason: { unified: "stop", raw: "stop" },
            usage,
          },
        ];
        if (summary) savedSummary = parts;
      }
      const completedParts = parts;
      return {
        stream: new ReadableStream<LanguageModelV3StreamPart>({
          start(controller) {
            for (const part of completedParts) controller.enqueue(part);
            controller.close();
          },
        }),
      };
    },
  });
  for (let replay = 0; replay < 2; replay++) {
    await runWithStepContext(
      { sessionId: "session-summary", seedStepSeq: 4 },
      async () => {
        const stream = streamResponse({
          model: "custom:fixture:small",
          prompt: "Continue.",
          silent: true,
          usageRecorder: record,
          authConfig: {
            customProviders: {
              fixture: {
                baseUrl: "https://example.invalid/v1",
                models: [
                  { id: "small", contextLength: 65536, maxOutputTokens: 32768 },
                ],
              },
            },
          },
          messages: [
            { role: "user", content: "Prior task." },
            { role: "assistant", content: "Historical text. ".repeat(12000) },
            { role: "user", content: "Continue." },
          ],
        });
        for await (const _part of stream.fullStream) {
        }
      },
    );
  }
  expect(physicalSummaries).toBe(mode === "replay" ? 1 : 2);
  expect(ledger.size).toBe(physicalSummaries);
  expect([...ledger.values()].reduce((sum, tokens) => sum + tokens, 0)).toBe(
    13 * physicalSummaries,
  );
});
