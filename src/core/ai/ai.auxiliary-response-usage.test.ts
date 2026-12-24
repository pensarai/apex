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
  "empty-id",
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
          : {
              response: {
                id:
                  mode === "empty-id" ? "" : `repair-response-${physicalCalls}`,
              },
            }),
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
  expect(new Set(receipts.map((receipt) => receipt.usageKey)).size).toBe(
    physicalCalls,
  );
  expect(
    receipts.every((receipt) => receipt.usageKey?.startsWith("repair:")),
  ).toBe(true);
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
  "empty-id",
  "journaled-empty-id",
  "recorded-raw-empty-id",
  "legacy-raw-empty-id",
] as const)("accounts for physical summaries with identical prompts (%s)", async (mode) => {
  let physicalSummaries = 0;
  let savedSummary: LanguageModelV3StreamPart[] | undefined;
  const ledger = new Map<string, number>();
  const keys = new Set<string>();
  let savedCompaction: unknown;
  let rawJournal: LanguageModelV3StreamPart[] | undefined;
  const record: UsageRecorder = async (_model, input, _output, context) => {
    if (context?.usageKind !== "summary") return;
    if (!context.usageEventId)
      throw new Error("Summary receipt is missing identity");
    if (!context.usageKey?.startsWith("summary:"))
      throw new Error("Summary receipt is missing its usage key");
    ledger.set(context.usageEventId, input);
    keys.add(context.usageKey);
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
                  id: summary
                    ? mode.includes("empty-id")
                      ? ""
                      : `summary-${physicalSummaries}`
                    : "primary",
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
          ...((mode === "recorded-raw-empty-id" ||
            mode === "legacy-raw-empty-id") && {
            languageModelMiddleware: {
              specificationVersion: "v3",
              wrapStream: async ({ doStream, params }) => {
                if (
                  !JSON.stringify(params.prompt).includes(
                    "Compact this conversation",
                  )
                )
                  return doStream();
                if (!rawJournal) {
                  const source = await doStream();
                  rawJournal = [];
                  const reader = source.stream.getReader();
                  try {
                    for (;;) {
                      const { done, value: part } = await reader.read();
                      if (done) break;
                      rawJournal.push(
                        structuredClone(
                          mode === "legacy-raw-empty-id" &&
                            part.type === "response-metadata"
                            ? { ...part, id: "" }
                            : part,
                        ),
                      );
                    }
                  } finally {
                    reader.releaseLock();
                  }
                }
                const parts = structuredClone(rawJournal);
                return {
                  stream: new ReadableStream<LanguageModelV3StreamPart>({
                    start(controller) {
                      for (const part of parts) controller.enqueue(part);
                      controller.close();
                    },
                  }),
                };
              },
            } as const,
          }),
          ...(mode === "journaled-empty-id" && {
            runContextCompaction: async <T>(work: () => Promise<T>) => {
              savedCompaction ??= JSON.parse(JSON.stringify(await work()));
              return savedCompaction as T;
            },
          }),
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
  expect(physicalSummaries).toBe(
    mode === "replay" ||
      mode === "journaled-empty-id" ||
      mode.includes("raw-empty-id")
      ? 1
      : 2,
  );
  expect(ledger.size).toBe(physicalSummaries);
  expect(keys.size).toBe(physicalSummaries);
  if (mode === "recorded-raw-empty-id") {
    expect(
      rawJournal?.find((part) => part.type === "response-metadata")?.id,
    ).toBeTruthy();
  }
  expect([...ledger.values()].reduce((sum, tokens) => sum + tokens, 0)).toBe(
    13 * physicalSummaries,
  );
});
