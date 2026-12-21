// A turn resumed after summarization runs inside the summarization stream, so
// its idle inbox wait (`getPendingMessages(true)`) happens while the outer
// wrapper awaits its next chunk. That wait is not a stalled provider: the
// outer idle timeout must not resume the turn while it is still pending.

import type { ModelMessage, StreamTextResult, ToolSet } from "ai";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { StreamResponseOpts } from "./ai";

const { createSummarizationStream } = vi.hoisted(() => ({
  createSummarizationStream: vi.fn(),
}));

vi.mock("./utils", async () => {
  const actual = await vi.importActual<typeof import("./utils")>("./utils");
  return { ...actual, createSummarizationStream };
});

const { streamResponse } = await import("./ai");

const WAIT_MS = 6 * 60 * 1000;

afterEach(() => {
  vi.useRealTimers();
  createSummarizationStream.mockReset();
});

describe("idle timeout during a pending-message wait", () => {
  it("does not resume a summarized turn while its inbox wait is pending", async () => {
    vi.useFakeTimers();
    createSummarizationStream.mockImplementation(
      (_messages: ModelMessage[], opts: StreamResponseOpts) =>
        ({
          fullStream: (async function* () {
            yield { type: "start" };
            await opts.getPendingMessages?.(true);
          })(),
          response: Promise.resolve({ messages: [] }),
        }) as unknown as StreamTextResult<ToolSet, never>,
    );
    let waits = 0;
    const getPendingMessages = vi.fn(async (wait: boolean) => {
      if (wait && waits++ === 0)
        await new Promise((resolve) => setTimeout(resolve, WAIT_MS));
      return [];
    });

    const stream = streamResponse({
      model: "claude-sonnet-4-5",
      prompt: "anything",
      messages: Array.from({ length: 100 }, () => ({
        role: "user" as const,
        content: "x".repeat(50_000),
      })),
      silent: true,
      getPendingMessages,
    });

    const consumed = (async () => {
      for await (const chunk of stream.fullStream) void chunk;
    })();
    const settled = consumed.then(
      () => undefined,
      (error: unknown) => error,
    );
    await vi.advanceTimersByTimeAsync(WAIT_MS + 1000);

    expect(await settled).toBeUndefined();
    expect(createSummarizationStream).toHaveBeenCalledTimes(1);
  });
});
