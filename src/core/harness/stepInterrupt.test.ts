import type { LanguageModelV3StreamPart } from "@ai-sdk/provider";
import { describe, expect, it, vi } from "vitest";
import { runWithNativeRolloutOperation } from "../ai/native-rollout-evidence";
import {
  createStepInterrupt,
  STEP_INTERRUPT_REASON,
  type StepInterruptOptions,
} from "./stepInterrupt";

function sourceStream() {
  let push!: (part: LanguageModelV3StreamPart) => void;
  let cancelled: unknown;
  const stream = new ReadableStream<LanguageModelV3StreamPart>({
    start(controller) {
      push = (part) => controller.enqueue(part);
    },
    cancel(reason) {
      cancelled = reason;
    },
  });
  return { stream, push, cancelled: () => cancelled };
}

async function open(
  source: ReturnType<typeof sourceStream>,
  options?: StepInterruptOptions,
  step = createStepInterrupt(options),
) {
  const wrapStream = step.middleware.wrapStream as (
    options: unknown,
  ) => Promise<{ stream: ReadableStream<LanguageModelV3StreamPart> }>;
  const result = await wrapStream({
    doStream: async () => ({ stream: source.stream }),
    model: { provider: "test", modelId: "m" },
  });
  return { step, reader: result.stream.getReader() };
}

describe("createStepInterrupt", () => {
  it("ends a text step with closed blocks and a stop finish, keeping the partial text", async () => {
    const source = sourceStream();
    const { step, reader } = await open(source);
    source.push({ type: "text-start", id: "t1" });
    source.push({ type: "text-delta", id: "t1", delta: "partial" });
    expect((await reader.read()).value?.type).toBe("text-start");
    expect((await reader.read()).value?.type).toBe("text-delta");

    const pending = reader.read();
    expect(step.interrupt()).toBe(true);
    expect((await pending).value).toEqual({ type: "text-end", id: "t1" });
    const finish = (await reader.read()).value;
    expect(finish).toMatchObject({
      type: "finish",
      finishReason: { unified: "stop" },
      usage: { inputTokens: { total: undefined } },
    });
    expect((await reader.read()).done).toBe(true);
    expect(source.cancelled()).toBe(STEP_INTERRUPT_REASON);
  });

  it("leaves a step with a started tool call alone", async () => {
    const source = sourceStream();
    const { step, reader } = await open(source);
    source.push({ type: "tool-input-start", id: "c1", toolName: "run" });
    await reader.read();
    expect(step.interrupt()).toBe(false);
    source.push({ type: "tool-input-end", id: "c1" });
    expect((await reader.read()).value?.type).toBe("tool-input-end");
  });

  it("ends a step inside a reasoning block once the block closes", async () => {
    const source = sourceStream();
    const { step, reader } = await open(source);
    source.push({ type: "reasoning-start", id: "r1" });
    await reader.read();
    const pending = reader.read();
    expect(step.interrupt()).toBe(true);
    source.push({ type: "reasoning-end", id: "r1" });
    expect((await pending).value?.type).toBe("reasoning-end");
    source.push({ type: "tool-input-start", id: "c1", toolName: "run" });
    expect((await reader.read()).value?.type).toBe("finish");
  });

  it("ends a step when the polled check says so, and stops polling after", async () => {
    vi.useFakeTimers();
    try {
      const shouldInterrupt = vi
        .fn<() => Promise<boolean>>()
        .mockResolvedValueOnce(false)
        .mockResolvedValue(true);
      const source = sourceStream();
      const { reader } = await open(source, { shouldInterrupt, pollMs: 10 });
      source.push({ type: "text-start", id: "t1" });
      await reader.read();
      const pending = reader.read();
      await vi.advanceTimersByTimeAsync(25);
      expect((await pending).value).toEqual({ type: "text-end", id: "t1" });
      expect((await reader.read()).value?.type).toBe("finish");
      await vi.advanceTimersByTimeAsync(100);
      expect(shouldInterrupt).toHaveBeenCalledTimes(2);
    } finally {
      vi.useRealTimers();
    }
  });

  it("never ends a context summary, which would be kept as if complete", async () => {
    const step = createStepInterrupt();
    const source = sourceStream();
    const { reader } = await runWithNativeRolloutOperation(
      { operationKind: "context.summarize" },
      () => open(source, undefined, step),
    );
    source.push({ type: "text-start", id: "t1" });
    await reader.read();
    expect(step.interrupt()).toBe(false);
    source.push({ type: "text-delta", id: "t1", delta: "rest" });
    expect((await reader.read()).value?.type).toBe("text-delta");

    const agentSource = sourceStream();
    const agent = await runWithNativeRolloutOperation(
      { operationKind: "agent.stream" },
      () => open(agentSource, undefined, step),
    );
    agentSource.push({ type: "text-start", id: "t2" });
    await agent.reader.read();
    expect(step.interrupt()).toBe(true);
  });

  it("is a no-op when no step is streaming", async () => {
    const source = sourceStream();
    const { step, reader } = await open(source);
    source.stream.cancel().catch(() => {});
    await reader.cancel();
    expect(step.interrupt()).toBe(false);
  });
});
