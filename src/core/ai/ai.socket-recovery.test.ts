import type {
  LanguageModelV3StreamPart,
  LanguageModelV3StreamResult,
} from "@ai-sdk/provider";
import {
  hasToolCall,
  simulateReadableStream,
  stepCountIs,
  type TextStreamPart,
  type ToolSet,
} from "ai";
import { MockLanguageModelV3 } from "ai/test";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { createRunInferenceRecorder } from "../runtime/runInference";
import type { RunModelStore } from "../runtime/runModelStore";
import type { ModelRetryDecision } from "./inference-attempt";

const state: { model?: MockLanguageModelV3 } = {};
vi.mock("./utils", async () => ({
  ...(await vi.importActual<typeof import("./utils")>("./utils")),
  getProviderModel: () => state.model,
}));
const { streamResponse } = await import("./ai");
const MODEL = "claude-haiku-4-5";
const usage = {
  inputTokens: { total: 10, noCache: 10, cacheRead: 0, cacheWrite: 0 },
  outputTokens: { total: 1, text: 1, reasoning: 0 },
};
const reset = () =>
  Object.assign(new TypeError("socket connection closed unexpectedly"), {
    code: "ECONNRESET",
  });
const streamOf = (
  chunks: LanguageModelV3StreamPart[],
): LanguageModelV3StreamResult => ({
  stream: simulateReadableStream({ chunks }),
});
const complete = () =>
  streamOf([
    { type: "text-start", id: "t" },
    { type: "text-delta", id: "t", delta: "Recovered" },
    { type: "text-end", id: "t" },
    { type: "finish", finishReason: { unified: "stop", raw: "stop" }, usage },
  ]);
async function drain(result: {
  fullStream: AsyncIterable<TextStreamPart<ToolSet>>;
}) {
  const parts: TextStreamPart<ToolSet>[] = [];
  for await (const part of result.fullStream) parts.push(part);
  return parts;
}
function recordingRetries() {
  const retries: ModelRetryDecision[] = [];
  const store = {
    startModelAttempt: async () => {},
    observeModelToolCall: async () => {},
    settleModelAttempt: async () => {},
    recordRetry: async (
      _a: string,
      _b: string,
      decision: ModelRetryDecision,
    ) => {
      retries.push(decision);
    },
    listModelAttempts: async () => [],
    listRetries: async () => [],
  } as unknown as RunModelStore;
  return {
    retries,
    recorder: createRunInferenceRecorder({
      runId: "run_socket_recovery",
      executionAttemptId: "exec_00000000-0000-4000-8000-000000000002",
      store,
    }),
  };
}
beforeEach(() => {
  state.model = undefined;
});

describe("interrupted inference connections", () => {
  it.each([
    "error-part",
    "reader-rejection",
  ])("recovers a socket reset reported as %s", async (mode) => {
    const { retries, recorder } = recordingRetries();
    const doStream = vi
      .fn()
      .mockResolvedValueOnce(
        mode === "error-part"
          ? streamOf([{ type: "error", error: reset() }])
          : {
              stream: new ReadableStream({
                pull(controller) {
                  controller.error(reset());
                },
              }),
            },
      )
      .mockImplementation(async () => complete());
    state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
    const result = streamResponse({
      prompt: "Continue reconnaissance",
      model: MODEL,
      silent: true,
      inferenceRecorder: recorder,
    });
    await drain(result);
    expect(await result.text).toBe("Recovered");
    expect(doStream).toHaveBeenCalledTimes(2);
    expect(retries).toEqual([
      expect.objectContaining({
        authority: "stream-transport",
        count: 1,
        maxRetries: 3,
      }),
    ]);
  });

  it.each([
    "error-part",
    "reader-rejection",
  ])("preserves executed tools and closes unfinished input after %s", async (mode) => {
    const effect = vi.fn(async () => "Saved evidence");
    const chunks: LanguageModelV3StreamPart[] = [
      {
        type: "tool-call",
        toolCallId: "saved",
        toolName: "effect",
        input: "{}",
      },
      { type: "tool-input-start", id: "partial", toolName: "effect" },
      { type: "tool-input-delta", id: "partial", delta: '{"target":' },
    ];
    let index = 0;
    const failed =
      mode === "error-part"
        ? streamOf([...chunks, { type: "error", error: reset() }])
        : {
            stream: new ReadableStream<LanguageModelV3StreamPart>({
              pull(controller) {
                if (index < chunks.length) controller.enqueue(chunks[index++]);
                else controller.error(reset());
              },
            }),
          };
    const doStream = vi
      .fn()
      .mockResolvedValueOnce(failed)
      .mockImplementation(async () => complete());
    state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
    const result = streamResponse({
      prompt: "Save evidence",
      model: MODEL,
      silent: true,
      stopWhen: stepCountIs(10),
      tools: { effect: { inputSchema: z.object({}), execute: effect } },
    });
    const parts = await drain(result);
    expect(await result.text).toBe("Recovered");
    expect(effect).toHaveBeenCalledTimes(1);
    expect(doStream).toHaveBeenCalledTimes(2);
    const prompt = doStream.mock.calls[1][0].prompt;
    expect(prompt[0]).toMatchObject({ role: "user" });
    expect(JSON.stringify(prompt)).toContain("Saved evidence");
    expect(
      prompt
        .flatMap((m: { content: unknown }) => m.content)
        .filter((p: { type: string }) => p.type === "tool-call"),
    ).toHaveLength(1);
    expect(
      parts.filter(
        (p) => p.type === "tool-result" && p.toolCallId === "partial",
      ),
    ).toHaveLength(1);
    const closed = parts.findIndex(
      (part) => part.type === "tool-result" && part.toolCallId === "partial",
    );
    const nextStep = parts.findIndex(
      (part, index) => index > closed && part.type === "start-step",
    );
    expect(nextStep).toBeGreaterThan(closed);
    expect(parts[closed]).toMatchObject({ output: { type: "error-text" } });
  });

  it("does not replay a tool whose outcome is unknown", async () => {
    const { retries, recorder } = recordingRetries();
    const doStream = vi.fn(async () =>
      streamOf([
        {
          type: "tool-call",
          toolCallId: "unconfirmed",
          toolName: "effect",
          input: "{}",
        },
        { type: "error", error: reset() },
      ]),
    );
    state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
    const result = streamResponse({
      prompt: "p",
      model: MODEL,
      silent: true,
      inferenceRecorder: recorder,
      tools: { effect: { inputSchema: z.object({}) } },
      stopWhen: stepCountIs(10),
    });
    await expect(drain(result)).rejects.toMatchObject({ code: "ECONNRESET" });
    expect(doStream).toHaveBeenCalledTimes(1);
    expect(retries).toEqual([]);
  });

  it("stops after three consecutive recovery attempts", async () => {
    const { retries, recorder } = recordingRetries();
    const doStream = vi.fn(async () =>
      streamOf([{ type: "error", error: reset() }]),
    );
    state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
    await expect(
      drain(
        streamResponse({
          prompt: "p",
          model: MODEL,
          silent: true,
          inferenceRecorder: recorder,
        }),
      ),
    ).rejects.toMatchObject({ code: "ECONNRESET" });
    expect(doStream).toHaveBeenCalledTimes(4);
    expect(retries.map(({ count }) => count)).toEqual([1, 2, 3]);
  });

  it("does not recover after user cancellation", async () => {
    const abort = new AbortController();
    const doStream = vi.fn(async () => {
      abort.abort(new Error("Cancelled"));
      return streamOf([{ type: "error", error: reset() }]);
    });
    state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
    await drain(
      streamResponse({
        prompt: "p",
        model: MODEL,
        silent: true,
        abortSignal: abort.signal,
      }),
    );
    expect(doStream).toHaveBeenCalledTimes(1);
  });
});

it.each([
  400, 401, 403, 422,
])("does not recover provider status %s even with a socket error cause", async (statusCode) => {
  const error = Object.assign(new Error("Provider rejected request"), {
    statusCode,
    cause: reset(),
  });
  const doStream = vi.fn(async () => streamOf([{ type: "error", error }]));
  state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
  await expect(
    drain(streamResponse({ prompt: "p", model: MODEL, silent: true })),
  ).rejects.toBe(error);
  expect(doStream).toHaveBeenCalledTimes(1);
});

it("forwards a tool result that settles while the failed stream drains", async () => {
  const effect = vi.fn(async () => {
    await new Promise((resolve) => setTimeout(resolve, 10));
    return "Saved during drain";
  });
  const doStream = vi
    .fn()
    .mockResolvedValueOnce(
      streamOf([
        {
          type: "tool-call",
          toolCallId: "late",
          toolName: "effect",
          input: "{}",
        },
        { type: "error", error: reset() },
      ]),
    )
    .mockImplementation(async () => complete());
  state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
  const parts = await drain(
    streamResponse({
      prompt: "p",
      model: MODEL,
      silent: true,
      tools: { effect: { inputSchema: z.object({}), execute: effect } },
      stopWhen: stepCountIs(10),
    }),
  );
  expect(effect).toHaveBeenCalledTimes(1);
  expect(doStream).toHaveBeenCalledTimes(2);
  expect(parts).toContainEqual(
    expect.objectContaining({
      type: "tool-result",
      toolCallId: "late",
      output: "Saved during drain",
    }),
  );
  expect(JSON.stringify(doStream.mock.calls[1][0].prompt)).toContain(
    "Saved during drain",
  );
});

it.each([
  "terminal-tool",
  "step-cap",
])("honors %s after a finalized tool without dispatching recovery", async (scenario) => {
  const effect = vi.fn(async () => "Plan submitted");
  const doStream = vi.fn(async () =>
    streamOf([
      {
        type: "tool-call",
        toolCallId: "plan",
        toolName: "submit_plan",
        input: "{}",
      },
      { type: "error", error: reset() },
    ]),
  );
  state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
  const result = streamResponse({
    prompt: "p",
    model: MODEL,
    silent: true,
    stopWhen:
      scenario === "terminal-tool"
        ? hasToolCall("submit_plan")
        : stepCountIs(1),
    tools: { submit_plan: { inputSchema: z.object({}), execute: effect } },
  });
  await drain(result);
  expect(doStream).toHaveBeenCalledTimes(1);
  expect(effect).toHaveBeenCalledTimes(1);
  expect(await result.steps).toHaveLength(1);
});

it("keeps the step cap across multiple interrupted attempts", async () => {
  const effect = vi.fn(async () => "Saved");
  const doStream = vi
    .fn()
    .mockResolvedValueOnce(streamOf([{ type: "error", error: reset() }]))
    .mockImplementation(async () =>
      streamOf([
        {
          type: "tool-call",
          toolCallId: "saved",
          toolName: "effect",
          input: "{}",
        },
        { type: "error", error: reset() },
      ]),
    );
  state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
  await drain(
    streamResponse({
      prompt: "p",
      model: MODEL,
      silent: true,
      stopWhen: stepCountIs(2),
      tools: { effect: { inputSchema: z.object({}), execute: effect } },
    }),
  );
  // The attempt that failed before any tool call is retried, not a step.
  expect(doStream).toHaveBeenCalledTimes(3);
  expect(effect).toHaveBeenCalledTimes(2);
});

it("ends a finalized step that a reset interrupts after every resume is spent", async () => {
  const effect = vi.fn(async () => "Saved");
  const doStream = vi
    .fn()
    .mockResolvedValueOnce(streamOf([{ type: "error", error: reset() }]))
    .mockResolvedValueOnce(streamOf([{ type: "error", error: reset() }]))
    .mockResolvedValueOnce(streamOf([{ type: "error", error: reset() }]))
    .mockImplementation(async () =>
      streamOf([
        {
          type: "tool-call",
          toolCallId: "saved",
          toolName: "effect",
          input: "{}",
        },
        { type: "error", error: reset() },
      ]),
    );
  state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
  await drain(
    streamResponse({
      prompt: "p",
      model: MODEL,
      silent: true,
      stopWhen: stepCountIs(1),
      tools: { effect: { inputSchema: z.object({}), execute: effect } },
    }),
  );
  expect(doStream).toHaveBeenCalledTimes(4);
  expect(effect).toHaveBeenCalledTimes(1);
});

it("retains a rejected submission in logical steps after recovery", async () => {
  const doStream = vi
    .fn()
    .mockResolvedValueOnce(
      streamOf([
        {
          type: "tool-call",
          toolCallId: "rejected",
          toolName: "submit_results",
          input: "{}",
        },
        { type: "error", error: reset() },
      ]),
    )
    .mockImplementation(async () => complete());
  state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
  const result = streamResponse({
    prompt: "p",
    model: MODEL,
    silent: true,
    stopWhen: stepCountIs(10),
    tools: { effect: { inputSchema: z.object({}) } },
  });
  await drain(result);
  const steps = await result.steps;
  expect(
    steps.some((step) =>
      step.toolCalls.some((call) => call.toolName === "submit_results"),
    ),
  ).toBe(true);
  expect(steps).toHaveLength(2);
  expect(await result.text).toBe("Recovered");
});

it("projects rejected names as text while retaining successful tool results", async () => {
  const effect = vi.fn(async () => "Saved evidence");
  const doStream = vi
    .fn()
    .mockResolvedValueOnce(
      streamOf([
        {
          type: "tool-call",
          toolCallId: "saved",
          toolName: "effect",
          input: "{}",
        },
        {
          type: "tool-call",
          toolCallId: "unknown",
          toolName: "list memories",
          input: "{}",
        },
        { type: "error", error: reset() },
      ]),
    )
    .mockImplementation(async () => complete());
  state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
  await drain(
    streamResponse({
      prompt: "p",
      model: MODEL,
      silent: true,
      stopWhen: stepCountIs(10),
      tools: { effect: { inputSchema: z.object({}), execute: effect } },
    }),
  );
  const prompt = doStream.mock.calls[1][0].prompt;
  const parts = prompt.flatMap((m: { content: unknown }) => m.content);
  expect(parts).not.toContainEqual(
    expect.objectContaining({ type: "tool-call", toolName: "list memories" }),
  );
  expect(parts).toContainEqual(
    expect.objectContaining({ type: "tool-call", toolName: "effect" }),
  );
  expect(JSON.stringify(prompt)).toContain(
    "[Tool call rejected; not executed]",
  );
  expect(JSON.stringify(prompt)).toContain("Saved evidence");
  expect(effect).toHaveBeenCalledTimes(1);
});

it("preserves the SDK's one-step default after recovering a failed attempt", async () => {
  const effect = vi.fn(async () => "Saved");
  const doStream = vi
    .fn()
    .mockResolvedValueOnce(streamOf([{ type: "error", error: reset() }]))
    .mockResolvedValueOnce(
      streamOf([
        {
          type: "tool-call",
          toolCallId: "saved",
          toolName: "effect",
          input: "{}",
        },
        {
          type: "finish",
          finishReason: { unified: "tool-calls", raw: "tool_use" },
          usage,
        },
      ]),
    )
    .mockImplementation(async () => complete());
  state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
  await drain(
    streamResponse({
      prompt: "p",
      model: MODEL,
      silent: true,
      tools: { effect: { inputSchema: z.object({}), execute: effect } },
    }),
  );
  expect(doStream).toHaveBeenCalledTimes(2);
  expect(effect).toHaveBeenCalledTimes(1);
});

it("recovers before any SDK step exists without retaining rejected result promises", async () => {
  const doStream = vi
    .fn()
    .mockRejectedValueOnce(reset())
    .mockResolvedValueOnce(complete());
  state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
  const result = streamResponse({ prompt: "p", model: MODEL, silent: true });
  const parts = await drain(result);
  expect(doStream).toHaveBeenCalledTimes(2);
  expect(await result.text).toBe("Recovered");
  expect(await result.steps).toHaveLength(1);
  expect(await result.totalUsage).toMatchObject({
    inputTokens: 10,
    outputTokens: 1,
  });
  expect(parts.at(-1)).toMatchObject({
    type: "finish",
    totalUsage: await result.totalUsage,
  });
});

it("lets a caller reject a failed terminal submission and continue recovery", async () => {
  const submit = vi
    .fn()
    .mockResolvedValueOnce({ success: false, error: "Plan file missing" })
    .mockResolvedValueOnce({ success: true });
  const doStream = vi
    .fn()
    .mockResolvedValueOnce(
      streamOf([
        {
          type: "tool-call",
          toolCallId: "rejected-plan",
          toolName: "submit_plan",
          input: "{}",
        },
        { type: "error", error: reset() },
      ]),
    )
    .mockResolvedValueOnce(
      streamOf([
        {
          type: "tool-call",
          toolCallId: "accepted-plan",
          toolName: "submit_plan",
          input: "{}",
        },
        {
          type: "finish",
          finishReason: { unified: "tool-calls", raw: "tool_use" },
          usage,
        },
      ]),
    );
  state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
  await drain(
    streamResponse({
      prompt: "p",
      model: MODEL,
      silent: true,
      stopWhen: ({ steps }) =>
        steps
          .at(-1)
          ?.toolResults.some(
            (result) =>
              typeof result.output === "object" &&
              result.output !== null &&
              (result.output as { success?: unknown }).success === true,
          ) ?? false,
      tools: { submit_plan: { inputSchema: z.object({}), execute: submit } },
    }),
  );
  expect(submit).toHaveBeenCalledTimes(2);
  expect(doStream).toHaveBeenCalledTimes(2);
});

it("reports the same accumulated usage in the finish event and result fields", async () => {
  const effect = vi.fn(async () => "Saved");
  const doStream = vi
    .fn()
    .mockResolvedValueOnce(
      streamOf([
        {
          type: "tool-call",
          toolCallId: "saved",
          toolName: "effect",
          input: "{}",
        },
        {
          type: "finish",
          finishReason: { unified: "tool-calls", raw: "tool_use" },
          usage,
        },
      ]),
    )
    .mockResolvedValueOnce(streamOf([{ type: "error", error: reset() }]))
    .mockResolvedValueOnce(complete());
  state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
  const result = streamResponse({
    prompt: "p",
    model: MODEL,
    silent: true,
    stopWhen: stepCountIs(10),
    tools: { effect: { inputSchema: z.object({}), execute: effect } },
  });
  const parts = await drain(result);
  expect(await result.totalUsage).toMatchObject({
    inputTokens: 20,
    outputTokens: 2,
  });
  expect(parts.at(-1)).toMatchObject({
    type: "finish",
    totalUsage: await result.totalUsage,
  });
  expect(effect).toHaveBeenCalledTimes(1);
});

it("does not let an earlier handled tool failure invalidate a later successful terminal tool", async () => {
  const doStream = vi
    .fn()
    .mockResolvedValueOnce(
      streamOf([
        {
          type: "tool-call",
          toolCallId: "earlier",
          toolName: "probe",
          input: "{}",
        },
        {
          type: "finish",
          finishReason: { unified: "tool-calls", raw: "tool_use" },
          usage,
        },
      ]),
    )
    .mockResolvedValueOnce(
      streamOf([
        {
          type: "tool-call",
          toolCallId: "submitted",
          toolName: "submit_plan",
          input: "{}",
        },
        { type: "error", error: reset() },
      ]),
    );
  state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
  await drain(
    streamResponse({
      prompt: "p",
      model: MODEL,
      silent: true,
      stopWhen: hasToolCall("submit_plan"),
      tools: {
        probe: {
          inputSchema: z.object({}),
          execute: async () => ({ success: false }),
        },
        submit_plan: {
          inputSchema: z.object({}),
          execute: async () => ({ success: true }),
        },
      },
    }),
  );
  expect(doStream).toHaveBeenCalledTimes(2);
});

it("preserves a completed authentication barrier as the caller's accepted result", async () => {
  const completeAuthentication = vi.fn(async () => ({
    success: false,
    barrier: "mfa",
  }));
  const doStream = vi.fn(async () =>
    streamOf([
      {
        type: "tool-call",
        toolCallId: "recorded-login",
        toolName: "complete_authentication",
        input: "{}",
      },
      { type: "error", error: reset() },
    ]),
  );
  state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
  const result = streamResponse({
    prompt: "p",
    model: MODEL,
    silent: true,
    stopWhen: hasToolCall("complete_authentication"),
    tools: {
      complete_authentication: {
        inputSchema: z.object({}),
        execute: completeAuthentication,
      },
    },
  });
  await drain(result);
  expect(completeAuthentication).toHaveBeenCalledTimes(1);
  expect(doStream).toHaveBeenCalledTimes(1);
  expect((await result.steps)[0].toolResults).toContainEqual(
    expect.objectContaining({ output: { success: false, barrier: "mfa" } }),
  );
});

it("retains completed-step usage when the next stream acquisition resets", async () => {
  const doStream = vi
    .fn()
    .mockResolvedValueOnce(
      streamOf([
        {
          type: "tool-call",
          toolCallId: "saved",
          toolName: "effect",
          input: "{}",
        },
        {
          type: "finish",
          finishReason: { unified: "tool-calls", raw: "tool_use" },
          usage,
        },
      ]),
    )
    .mockRejectedValueOnce(reset())
    .mockResolvedValueOnce(complete());
  state.model = new MockLanguageModelV3({ modelId: MODEL, doStream });
  const result = streamResponse({
    prompt: "p",
    model: MODEL,
    silent: true,
    stopWhen: stepCountIs(10),
    tools: {
      effect: { inputSchema: z.object({}), execute: async () => "Saved" },
    },
  });
  const parts = await drain(result);
  expect(doStream).toHaveBeenCalledTimes(3);
  expect(await result.totalUsage).toMatchObject({
    inputTokens: 20,
    outputTokens: 2,
  });
  expect(parts.at(-1)).toMatchObject({
    type: "finish",
    totalUsage: await result.totalUsage,
  });
});
