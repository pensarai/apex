// A turn resumed after summarization runs inside the summarization stream, so
// its idle inbox wait (`getPendingMessages(true)`) happens while the outer
// wrapper awaits its next chunk. That wait is not a stalled provider: the
// outer idle timeout must not resume the turn while it is still pending.

import type { LanguageModelV3StreamPart } from "@ai-sdk/provider";
import { simulateReadableStream } from "ai";
import { MockLanguageModelV3 } from "ai/test";
import { afterEach, describe, expect, it, vi } from "vitest";

const state: { model?: MockLanguageModelV3 } = {};
vi.mock("./utils", async () => ({
  ...(await vi.importActual<typeof import("./utils")>("./utils")),
  getProviderModel: () => state.model,
}));
const { streamResponse } = await import("./ai");

const WAIT_MS = 6 * 60 * 1000;

const reply = (text: string): LanguageModelV3StreamPart[] => [
  { type: "text-start", id: "t" },
  { type: "text-delta", id: "t", delta: text },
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

afterEach(() => {
  vi.useRealTimers();
});

describe("idle timeout during a pending-message wait", () => {
  it("does not resume a summarized turn while its inbox wait is pending", async () => {
    vi.useFakeTimers();
    state.model = new MockLanguageModelV3({
      doStream: async () => {
        if (waiting) modelCallsDuringWait++;
        return { stream: simulateReadableStream({ chunks: reply("Done.") }) };
      },
    });
    let waits = 0;
    let modelCallsDuringWait = 0;
    let waiting = false;
    const getPendingMessages = vi.fn(async (wait: boolean) => {
      if (wait && waits++ === 0) {
        waiting = true;
        await new Promise((resolve) => setTimeout(resolve, WAIT_MS));
        waiting = false;
      }
      return [];
    });
    const onSummarized = vi.fn();

    const stream = streamResponse({
      model: "claude-sonnet-4-5",
      prompt: "anything",
      messages: Array.from({ length: 100 }, () => ({
        role: "user" as const,
        content: "x".repeat(50_000),
      })),
      silent: true,
      getPendingMessages,
      onSummarized,
    });

    const settled = (async () => {
      for await (const chunk of stream.fullStream) void chunk;
    })().then(
      () => undefined,
      (error: unknown) => error,
    );
    await vi.advanceTimersByTimeAsync(WAIT_MS + 1000);

    expect(await settled).toBeUndefined();
    expect(waits).toBeGreaterThan(0);
    expect(modelCallsDuringWait).toBe(0);
    expect(onSummarized).toHaveBeenCalledTimes(1);
  });
});
