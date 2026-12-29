import type { LanguageModelV3StreamPart } from "@ai-sdk/provider";
import { stepCountIs } from "ai";
import { MockLanguageModelV3 } from "ai/test";
import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import type { UsageRecorder } from "./ai";

const state: { model?: MockLanguageModelV3 } = {};
vi.mock("./utils", async () => ({
  ...(await vi.importActual<typeof import("./utils")>("./utils")),
  getProviderModel: () => state.model,
}));
const {
  claimCallInStep,
  reportCallInStep,
  streamResponse,
  runWithStepContext,
} = await import("./ai");

const usage = {
  inputTokens: { total: 120, noCache: 10, cacheRead: 100, cacheWrite: 10 },
  outputTokens: { total: 12, text: 12, reasoning: undefined },
};

function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((done) => {
    resolve = done;
  });
  return { promise, resolve };
}

function responseFrom(parts: LanguageModelV3StreamPart[]) {
  return {
    stream: new ReadableStream<LanguageModelV3StreamPart>({
      start(controller) {
        for (const part of parts) controller.enqueue(part);
        controller.close();
      },
    }),
  };
}

const compactionHistory = [
  { role: "user" as const, content: "Prior task" },
  { role: "assistant" as const, content: "Old history. ".repeat(120_000) },
];

function timedProvider(
  compact: boolean,
  primary: () => Promise<ReturnType<typeof responseFrom>>,
) {
  const summary = vi.fn(async () =>
    responseFrom([
      { type: "text-start", id: "summary" },
      { type: "text-delta", id: "summary", delta: "Short summary." },
      { type: "text-end", id: "summary" },
      finish,
    ]),
  );
  state.model = new MockLanguageModelV3({
    doStream: (opts) =>
      JSON.stringify(opts.prompt).includes("Compact this conversation")
        ? summary()
        : primary(),
  });
  return {
    summary,
    messages: compact ? compactionHistory : undefined,
  };
}

const finish = {
  type: "finish",
  finishReason: { unified: "stop", raw: "stop" },
  usage,
} satisfies LanguageModelV3StreamPart;

async function consume(result: ReturnType<typeof streamResponse>) {
  for await (const _part of result.fullStream) {
  }
}

const streamPaths = ["text", "textStream", "fullStream"] as const;

async function consumePath(
  result: ReturnType<typeof streamResponse>,
  path: (typeof streamPaths)[number],
) {
  if (path === "text") return result.text;
  if (path === "fullStream") return consume(result);
  for await (const _part of result.textStream) {
  }
}

it("retains the public model, call, recorder usage signature", async () => {
  const record = vi.fn<UsageRecorder>();
  await Reflect.apply(reportCallInStep, undefined, [
    "claude-haiku-4-5",
    {
      startedAt: new Date(0),
      usage: { inputTokens: 120, outputTokens: 12 },
      slot: claimCallInStep("auxiliary"),
    },
    record,
  ]);
  expect(record).toHaveBeenCalledExactlyOnceWith(
    "claude-haiku-4-5",
    120,
    12,
    expect.objectContaining({
      usageEventId: expect.any(String),
      occurredAt: new Date(0).toISOString(),
    }),
  );
});

it.each([
  false,
  true,
])("waits through the idle deadline for the finished provider receipt (proactive compaction: %s)", async (compact) => {
  vi.useFakeTimers();
  try {
    const failure = new Error("Late receipt failure");
    const provider = vi.fn(async () => ({
      stream: new ReadableStream<LanguageModelV3StreamPart>({
        start(controller) {
          setTimeout(() => {
            controller.enqueue(finish);
            controller.close();
          }, 250_000);
        },
      }),
    }));
    const { summary, messages } = timedProvider(compact, provider);
    const accept = vi.fn(async () => ({ action: "accept" as const }));
    const record = vi.fn<UsageRecorder>(
      async (_model, _input, _output, context) => {
        if (context?.usageKind === "summary") return;
        await new Promise<void>((resolve) => setTimeout(resolve, 100_000));
        throw failure;
      },
    );
    const result = consume(
      streamResponse({
        model: "claude-haiku-4-5",
        prompt: "Synthetic late receipt",
        messages,
        usageRecorder: record,
        getTurnContinuation: accept,
        silent: true,
      }),
    ).catch((error: unknown) => error);
    await vi.advanceTimersByTimeAsync(351_000);
    expect(provider).toHaveBeenCalledOnce();
    expect(summary).toHaveBeenCalledTimes(Number(compact));
    expect(await result).toBe(failure);
    expect(accept).not.toHaveBeenCalled();
  } finally {
    vi.useRealTimers();
  }
});

it.each(
  streamPaths,
)("cancels an open provider source when the receipt fails (%s)", async (path) => {
  const failure = new Error("Receipt failure");
  const cleanup = deferred();
  const cancel = vi.fn(async () => {
    await cleanup.promise;
    throw new Error("Synthetic cleanup failure");
  });
  state.model = new MockLanguageModelV3({
    doStream: async () => ({
      stream: new ReadableStream<LanguageModelV3StreamPart>({
        start(controller) {
          controller.enqueue(finish);
        },
        cancel,
      }),
    }),
  });
  const result = streamResponse({
    model: "claude-haiku-4-5",
    prompt: "Synthetic open source",
    usageRecorder: async () => {
      throw failure;
    },
    silent: true,
  });
  const completion = consumePath(result, path);
  const settled = vi.fn();
  const rejection = Promise.resolve(completion).catch((error: unknown) => {
    settled(error);
    return error;
  });
  try {
    await vi.waitFor(() =>
      expect(cancel).toHaveBeenCalledExactlyOnceWith(failure),
    );
    expect(settled).not.toHaveBeenCalled();
  } finally {
    cleanup.resolve();
  }
  expect(await rejection).toBe(failure);
  expect(cancel).toHaveBeenCalledExactlyOnceWith(failure);
});

it.each(
  streamPaths.flatMap((path) =>
    (["failure", "stop failure", "stop success"] as const).map((outcome) => ({
      path,
      outcome,
    })),
  ),
)("settles the second receipt after a successful first step with buffered text ($path, $outcome)", async ({
  path,
  outcome,
}) => {
  const failure = new Error("Second receipt failed");
  const abort = new AbortController();
  const started = deferred();
  const release = deferred();
  const step = (number: number) => {
    const id = `step-${number}`;
    const call = {
      type: "tool-call",
      toolCallId: id,
      toolName: "echo",
      input: "{}",
    } satisfies LanguageModelV3StreamPart;
    const textStart = {
      type: "text-start",
      id,
    } satisfies LanguageModelV3StreamPart;
    const text: LanguageModelV3StreamPart[] = [
      { type: "text-delta", id, delta: `step ${number}` },
      { type: "text-end", id },
    ];
    return responseFrom([
      textStart,
      ...(number === 1 ? [...text, call] : [call, ...text]),
      { ...finish, finishReason: { unified: "tool-calls", raw: "tool-calls" } },
    ]);
  };
  const provider = vi
    .fn(async () => step(1))
    .mockImplementationOnce(async () => step(1))
    .mockImplementationOnce(async () => step(2));
  state.model = new MockLanguageModelV3({ doStream: provider });
  const usageRecorder = vi
    .fn<UsageRecorder>()
    .mockResolvedValueOnce(undefined)
    .mockImplementationOnce(async () => {
      started.resolve();
      await release.promise;
      if (outcome !== "stop success") throw failure;
    });
  const execute = vi.fn(async () => "done");
  const onStepFinish = vi.fn();
  const result = streamResponse({
    model: "claude-haiku-4-5",
    prompt: "Synthetic two-step receipt failure",
    usageRecorder,
    tools: { echo: { inputSchema: z.object({}), execute } },
    stopWhen: stepCountIs(2),
    onStepFinish,
    abortSignal: abort.signal,
    silent: true,
  });
  const settled = vi.fn();
  const completion = consumePath(result, path).finally(settled);
  void completion.catch(() => {});
  await started.promise;
  if (outcome !== "failure") {
    abort.abort();
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  release.resolve();
  expect(settled).not.toHaveBeenCalled();
  if (outcome === "stop success") {
    await expect(completion).resolves.toBe(
      path === "text" ? "step 1" : undefined,
    );
  } else {
    await expect(completion).rejects.toBe(failure);
  }
  expect(onStepFinish).toHaveBeenCalledExactlyOnceWith(
    expect.objectContaining({ text: "step 1" }),
  );
  expect(execute).toHaveBeenCalledOnce();
  expect(usageRecorder).toHaveBeenCalledTimes(2);
  expect(provider).toHaveBeenCalledTimes(2);
});

it.each(
  streamPaths,
)("surfaces the receipt failure within the drain bound when cancellation stalls (%s)", async (path) => {
  vi.useFakeTimers();
  try {
    const failure = new Error("Receipt failure");
    const cancel = vi.fn(() => new Promise<void>(() => {}));
    const provider = vi.fn(async () => ({
      stream: new ReadableStream<LanguageModelV3StreamPart>({
        start(controller) {
          controller.enqueue(finish);
        },
        cancel,
      }),
    }));
    state.model = new MockLanguageModelV3({ doStream: provider });
    const result = streamResponse({
      model: "claude-haiku-4-5",
      prompt: "Synthetic stalled cancellation",
      usageRecorder: async () => {
        throw failure;
      },
      silent: true,
    });
    const rejected = vi.fn();
    void consumePath(result, path).catch(rejected);
    await vi.advanceTimersByTimeAsync(29_999);
    expect(cancel).toHaveBeenCalledExactlyOnceWith(failure);
    expect(rejected).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    expect(rejected).toHaveBeenCalledExactlyOnceWith(failure);
    expect(cancel).toHaveBeenCalledOnce();
    expect(provider).toHaveBeenCalledOnce();
  } finally {
    vi.useRealTimers();
  }
});

it.each([
  false,
  true,
])("keeps the idle deadline alive for buffered tool input progress (proactive compaction: %s)", async (compact) => {
  vi.useFakeTimers();
  try {
    const execute = vi.fn(async () => "done");
    const timers: ReturnType<typeof setTimeout>[] = [];
    const provider = vi.fn(async () => ({
      stream: new ReadableStream<LanguageModelV3StreamPart>({
        start(controller) {
          controller.enqueue({
            type: "tool-call",
            toolCallId: "first",
            toolName: "hold",
            input: "{}",
          });
          controller.enqueue({
            type: "tool-input-start",
            id: "second",
            toolName: "hold",
          });
          for (let index = 1; index <= 6; index++) {
            timers.push(
              setTimeout(
                () =>
                  controller.enqueue({
                    type: "tool-input-delta",
                    id: "second",
                    delta: " ",
                  }),
                index * 51_000,
              ),
            );
          }
          timers.push(
            setTimeout(() => {
              controller.enqueue({ type: "tool-input-end", id: "second" });
              controller.enqueue({
                type: "tool-call",
                toolCallId: "second",
                toolName: "hold",
                input: "{}",
              });
              controller.enqueue(finish);
              controller.close();
            }, 307_000),
          );
        },
        cancel() {
          for (const timer of timers) clearTimeout(timer);
        },
      }),
    }));
    const { summary, messages } = timedProvider(compact, provider);
    const record = vi.fn<UsageRecorder>(async () => {
      expect(execute).not.toHaveBeenCalled();
    });
    const result = consume(
      streamResponse({
        model: "claude-haiku-4-5",
        prompt: "Synthetic input progress",
        messages,
        tools: { hold: { inputSchema: z.object({}), execute } },
        usageRecorder: record,
        silent: true,
      }),
    ).catch((error: unknown) => error);
    await vi.advanceTimersByTimeAsync(308_000);
    expect(provider).toHaveBeenCalledOnce();
    expect(summary).toHaveBeenCalledTimes(Number(compact));
    expect(await result).toBeUndefined();
    expect(execute).toHaveBeenCalledTimes(2);
  } finally {
    vi.useRealTimers();
  }
});

it("does not spend the primary allowance on an error-only finish", async () => {
  const emptyUsage = {
    inputTokens: {
      total: undefined,
      noCache: undefined,
      cacheRead: undefined,
      cacheWrite: undefined,
    },
    outputTokens: { total: undefined, text: undefined, reasoning: undefined },
  };
  const provider = vi
    .fn()
    .mockResolvedValueOnce(
      responseFrom([
        { type: "error", error: new Error("rate limit exceeded") },
        {
          type: "finish",
          finishReason: { unified: "error", raw: "error" },
          usage: emptyUsage,
        },
      ]),
    )
    .mockResolvedValueOnce(
      responseFrom([
        { type: "text-start", id: "recovered" },
        { type: "text-delta", id: "recovered", delta: "OK" },
        { type: "text-end", id: "recovered" },
        { ...finish, usage: emptyUsage },
      ]),
    );
  state.model = new MockLanguageModelV3({ doStream: provider });
  const record = vi.fn<UsageRecorder>();
  await consume(
    streamResponse({
      model: "claude-haiku-4-5",
      prompt: "Synthetic error finish",
      usageRecorder: record,
      remainingPrimarySteps: () => 1 - record.mock.calls.length,
      silent: true,
    }),
  );
  expect(provider).toHaveBeenCalledTimes(2);
  expect(record).toHaveBeenCalledOnce();
  expect(record.mock.calls[0]?.slice(1, 3)).toEqual([0, 0]);
});

it("reports each provider-executed repair after its own primary receipt", async () => {
  let step = 0;
  const provider = vi.fn(async () => {
    step++;
    const parts: LanguageModelV3StreamPart[] = [
      {
        type: "tool-call",
        toolCallId: `remote-${step}`,
        toolName: "count",
        input: '{"value":"invalid"}',
        providerExecuted: true,
      },
      {
        type: "tool-call",
        toolCallId: `local-${step}`,
        toolName: "hold",
        input: "{}",
      },
    ];
    return {
      stream: new ReadableStream<LanguageModelV3StreamPart>({
        start(controller) {
          for (const part of parts) controller.enqueue(part);
          setTimeout(() => {
            controller.enqueue({
              ...finish,
              finishReason: { unified: "tool-calls", raw: "tool-calls" },
            });
            controller.close();
          }, 30);
        },
      }),
    };
  });
  const repair = vi.fn(async () => ({
    content: [{ type: "text" as const, text: '{"value":1}' }],
    finishReason: { unified: "stop" as const, raw: "stop" },
    usage,
    warnings: [],
  }));
  state.model = new MockLanguageModelV3({
    doStream: provider,
    doGenerate: repair,
  });
  const record = vi.fn<UsageRecorder>();
  await runWithStepContext({ sessionId: "repair-steps" }, () =>
    consume(
      streamResponse({
        model: "claude-haiku-4-5",
        prompt: "Synthetic per-step repair accounting",
        usageRecorder: record,
        tools: {
          count: { inputSchema: z.object({ value: z.number() }) },
          hold: { inputSchema: z.object({}), execute: async () => "done" },
        },
        stopWhen: stepCountIs(2),
        silent: true,
      }),
    ),
  );
  expect(repair).toHaveBeenCalledTimes(2);
  expect(
    record.mock.calls.map(([, , , context]) => [
      context?.stepSeq,
      context?.usageKind,
    ]),
  ).toEqual([
    [0, undefined],
    [0, "repair"],
    [1, undefined],
    [1, "repair"],
  ]);
});

it("does not treat a receipt write returning 429 as a provider retry", async () => {
  const failure = Object.assign(new Error("Receipt write rejected"), {
    statusCode: 429,
  });
  const record = vi.fn<UsageRecorder>().mockRejectedValueOnce(failure);
  const accept = vi.fn(async () => ({ action: "accept" as const }));
  const provider = vi.fn(async () => responseFrom([finish]));
  state.model = new MockLanguageModelV3({ doStream: provider });
  const result = streamResponse({
    model: "claude-haiku-4-5",
    prompt: "Synthetic receipt failure",
    usageRecorder: record,
    getTurnContinuation: accept,
    silent: true,
  });

  await expect(consume(result)).rejects.toBe(failure);
  expect(provider).toHaveBeenCalledOnce();
  expect(accept).not.toHaveBeenCalled();
});

it("records usage before releasing the original tool and text order", async () => {
  const execute = vi.fn(async () => "done");
  const record = vi.fn(async () => {
    expect(execute).not.toHaveBeenCalled();
  });
  state.model = new MockLanguageModelV3({
    doStream: async () =>
      responseFrom([
        {
          type: "tool-call",
          toolCallId: "local",
          toolName: "hold",
          input: "{}",
        },
        { type: "text-start", id: "middle" },
        { type: "text-delta", id: "middle", delta: "In between" },
        { type: "text-end", id: "middle" },
        {
          type: "tool-call",
          toolCallId: "remote",
          toolName: "hold",
          providerExecuted: true,
          input: "{}",
        },
        finish,
      ]),
  });
  const result = streamResponse({
    model: "claude-haiku-4-5",
    prompt: "Synthetic part order",
    usageRecorder: record,
    tools: { hold: { inputSchema: z.object({}), execute } },
    silent: true,
  });

  await consume(result);
  const response = await result.response;
  const parts = response.messages.flatMap((message) =>
    message.role === "assistant" && Array.isArray(message.content)
      ? message.content.flatMap((part) =>
          part.type === "tool-call"
            ? [part.toolCallId]
            : part.type === "text"
              ? [part.text]
              : [],
        )
      : [],
  );
  expect(parts).toEqual(["local", "In between", "remote"]);
  expect(record).toHaveBeenCalledOnce();
  expect(execute).toHaveBeenCalledOnce();
});

it.each([
  0, 1,
])("caps cold resume to its %i remaining primary calls", async (initial) => {
  let allowance = initial;
  const provider = vi.fn(async () => responseFrom([finish]));
  state.model = new MockLanguageModelV3({ doStream: provider });
  const pending = vi.fn(async (wait: boolean) =>
    wait ? [{ role: "user" as const, content: "Pending work" }] : [],
  );
  const accept = vi.fn(async () => ({ action: "accept" as const }));
  const run = async () =>
    consume(
      streamResponse({
        model: "claude-haiku-4-5",
        prompt: "Synthetic budget",
        stopWhen: stepCountIs(3),
        remainingPrimarySteps: () => allowance,
        usageRecorder: async () => {
          allowance -= 1;
        },
        getPendingMessages: pending,
        getTurnContinuation: accept,
        silent: true,
      }),
    );

  const consumed = run();
  if (initial === 0) {
    await expect(consumed).rejects.toThrow(/limit exhausted/i);
  } else {
    await consumed;
  }
  expect(provider).toHaveBeenCalledTimes(initial);
  expect(accept).toHaveBeenCalledTimes(initial);
  expect(pending.mock.calls.some(([wait]) => wait)).toBe(false);
});

describe("completed provider usage during a held tool", () => {
  it.each([
    "abort",
    "complete",
  ] as const)("records the completed call once on %s", async (outcome) => {
    const entered = deferred();
    const release = deferred();
    const abort = new AbortController();
    const record = vi.fn<UsageRecorder>(async () => {});
    const provider = vi.fn(async () => ({
      stream: new ReadableStream<LanguageModelV3StreamPart>({
        start(controller) {
          controller.enqueue({ type: "stream-start", warnings: [] });
          controller.enqueue({
            type: "tool-call",
            toolCallId: "call-held",
            toolName: "hold",
            input: "{}",
          });
          controller.enqueue({
            type: "finish",
            finishReason: { unified: "tool-calls", raw: "tool_use" },
            usage,
          });
          controller.close();
        },
      }),
    }));
    state.model = new MockLanguageModelV3({ doStream: provider });
    await runWithStepContext(
      { sessionId: "session-usage", seedStepSeq: 4 },
      async () => {
        const stream = await streamResponse({
          model: "claude-haiku-4-5",
          system: "Synthetic accounting test.",
          prompt: "Wait for the test barrier.",
          abortSignal: abort.signal,
          usageRecorder: record,
          tools: {
            hold: {
              inputSchema: z.object({}),
              execute: async () => {
                entered.resolve();
                await release.promise;
                return "released";
              },
            },
          },
          silent: true,
        });
        const consumed = (async () => {
          for await (const _part of stream.fullStream) {
          }
        })();
        await entered.promise;
        if (outcome === "abort")
          abort.abort(new DOMException("Stopped by test", "AbortError"));
        release.resolve();
        await consumed;
      },
    );
    expect(provider).toHaveBeenCalledOnce();
    expect(record).toHaveBeenCalledExactlyOnceWith(
      "claude-haiku-4-5",
      120,
      12,
      {
        sessionId: "session-usage",
        stepSeq: 4,
        cacheReadTokens: 100,
        cacheWriteTokens: 10,
        usageEventId: "session-usage:4:0",
        occurredAt: expect.any(String),
      },
    );
  });
});

it.each([
  "plain",
  "transport",
] as const)("refuses tool execution when usage persistence fails (%s)", async (kind) => {
  const failure = Object.assign(
    new Error("Usage persistence rejected"),
    kind === "transport" ? { code: "ECONNRESET" } : {},
  );
  const execute = vi.fn(async () => "unexpected");
  const record = vi.fn(async () => {
    throw failure;
  });
  const provider = vi.fn(async () => ({
    stream: new ReadableStream<LanguageModelV3StreamPart>({
      start(controller) {
        controller.enqueue({
          type: "tool-call",
          toolCallId: "call-fenced",
          toolName: "hold",
          input: "{}",
        });
        controller.enqueue({
          type: "finish",
          finishReason: { unified: "tool-calls", raw: "tool_use" },
          usage,
        });
        controller.close();
      },
    }),
  }));
  state.model = new MockLanguageModelV3({ doStream: provider });
  const consume = runWithStepContext(
    { sessionId: "session-usage" },
    async () => {
      const stream = streamResponse({
        model: "claude-haiku-4-5",
        prompt: "Synthetic persistence failure.",
        usageRecorder: record,
        tools: { hold: { inputSchema: z.object({}), execute } },
        silent: true,
      });
      for await (const _part of stream.fullStream) {
      }
    },
  );
  await expect(consume).rejects.toBe(failure);
  expect(provider).toHaveBeenCalledOnce();
  expect(record).toHaveBeenCalledOnce();
  expect(execute).not.toHaveBeenCalled();
});

it.each([
  "complete",
  "abort",
] as const)("awaits the primary receipt and respects %s before starting any tool", async (outcome) => {
  const abort = new AbortController();
  const recording = deferred();
  const saved = deferred();
  const execute = vi.fn(async () => "done");
  const record = vi.fn(async () => {
    recording.resolve();
    await saved.promise;
  });
  state.model = new MockLanguageModelV3({
    doStream: async () => ({
      stream: new ReadableStream<LanguageModelV3StreamPart>({
        start(controller) {
          controller.enqueue({
            type: "tool-call",
            toolCallId: "call-fenced",
            toolName: "hold",
            input: "{}",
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
  const consume = runWithStepContext(
    { sessionId: "session-usage" },
    async () => {
      const stream = streamResponse({
        model: "claude-haiku-4-5",
        prompt: "Synthetic persistence barrier.",
        abortSignal: abort.signal,
        usageRecorder: record,
        tools: { hold: { inputSchema: z.object({}), execute } },
        silent: true,
      });
      for await (const _part of stream.fullStream) {
      }
    },
  );
  await recording.promise;
  expect(execute).not.toHaveBeenCalled();
  if (outcome === "abort")
    abort.abort(new DOMException("Stopped during usage write", "AbortError"));
  const completed =
    outcome === "abort"
      ? expect(consume).rejects.toBe(abort.signal.reason)
      : expect(consume).resolves.toBeUndefined();
  saved.resolve();
  await completed;
  expect(record).toHaveBeenCalledOnce();
  expect(execute).toHaveBeenCalledTimes(outcome === "abort" ? 0 : 1);
});

it.each([
  ["valid", "fullStream"],
  ["invalid", "fullStream"],
  ["refused", "fullStream"],
  ["provider-error", "fullStream"],
  ["zero-primary", "fullStream"],
  ["record-error", "fullStream"],
  ["record-error", "text"],
  ["record-error", "textStream"],
] as const)("accounts for completed repair independently of tool result (%s, %s)", async (outcome, path) => {
  const persistenceFailure = Object.assign(
    new Error("Repair usage write rejected"),
    { code: "ECONNRESET" },
  );
  const record = vi.fn<UsageRecorder>(
    async (_model, _input, _output, context) => {
      if (outcome === "record-error" && context?.usageKind === "repair")
        throw persistenceFailure;
    },
  );
  const execute = vi.fn(async () => "done");
  const repairUsage = {
    inputTokens: { total: 15, noCache: 5, cacheRead: 8, cacheWrite: 2 },
    outputTokens: { total: 3, text: 3, reasoning: undefined },
  };
  const generate = vi.fn(async () => {
    if (outcome === "provider-error")
      throw new Error("Synthetic provider refusal before response");
    return {
      content: [
        {
          type: "text" as const,
          text:
            outcome === "refused"
              ? "Cannot provide JSON"
              : JSON.stringify({
                  count: outcome === "invalid" ? "still invalid" : 2,
                }),
        },
      ],
      finishReason: { unified: "stop" as const, raw: "stop" },
      response: { id: "repair-response" },
      usage: repairUsage,
      warnings: [],
    };
  });
  state.model = new MockLanguageModelV3({
    doGenerate: generate,
    doStream: async () => ({
      stream: new ReadableStream<LanguageModelV3StreamPart>({
        start(controller) {
          controller.enqueue({ type: "text-start", id: "text" });
          controller.enqueue({
            type: "text-delta",
            id: "text",
            delta: "step 1",
          });
          controller.enqueue({ type: "text-end", id: "text" });
          controller.enqueue({
            type: "tool-call",
            toolCallId: "call-repair",
            toolName: "count",
            input: '{"count":"invalid"}',
          });
          controller.enqueue({
            type: "finish",
            finishReason: { unified: "tool-calls", raw: "tool_use" },
            usage:
              outcome === "zero-primary"
                ? {
                    inputTokens: {
                      total: 0,
                      noCache: 0,
                      cacheRead: 0,
                      cacheWrite: 0,
                    },
                    outputTokens: { total: 0, text: 0, reasoning: undefined },
                  }
                : usage,
          });
          controller.close();
        },
      }),
    }),
  });
  const consumed = runWithStepContext(
    { sessionId: "session-usage", seedStepSeq: 7 },
    async () => {
      const stream = streamResponse({
        model: "claude-haiku-4-5",
        prompt: "Synthetic input validation.",
        usageRecorder: record,
        tools: {
          count: { inputSchema: z.object({ count: z.number() }), execute },
        },
        silent: true,
      });
      return consumePath(stream, path);
    },
  );
  if (outcome === "record-error")
    await expect(consumed).rejects.toBe(persistenceFailure);
  else await consumed;
  expect(generate).toHaveBeenCalledOnce();
  expect(record).toHaveBeenCalledTimes(outcome === "provider-error" ? 1 : 2);
  expect(record.mock.calls[0]).toEqual([
    "claude-haiku-4-5",
    outcome === "zero-primary" ? 0 : 120,
    outcome === "zero-primary" ? 0 : 12,
    expect.objectContaining({ sessionId: "session-usage", stepSeq: 7 }),
  ]);
  if (outcome !== "provider-error")
    expect(record.mock.calls[1]).toEqual([
      "claude-haiku-4-5",
      15,
      3,
      {
        sessionId: "session-usage",
        stepSeq: 7,
        usageKind: "repair",
        usageEventId: `session-usage:7:${JSON.stringify(["repair:call-repair", "repair-response"])}`,
        usageKey: `repair:${JSON.stringify(["call-repair", "repair-response"])}`,
        cacheReadTokens: 8,
        cacheWriteTokens: 2,
        occurredAt: expect.any(String),
      },
    ]);
  expect(execute).toHaveBeenCalledTimes(
    outcome === "valid" || outcome === "zero-primary" ? 1 : 0,
  );
});

it.each([
  "single",
  "twice",
  "persist-error",
  "context-error",
] as const)("records auxiliary summaries without advancing primary identity (%s)", async (mode) => {
  const persistenceFailure = Object.assign(
    new Error(
      mode === "context-error"
        ? "token limit persistence failure"
        : "Summary usage write rejected",
    ),
    { code: "ECONNRESET" },
  );
  const record = vi.fn<UsageRecorder>(
    async (_model, _input, _output, context) => {
      if (
        (mode === "persist-error" || mode === "context-error") &&
        context?.usageKind === "summary"
      )
        throw persistenceFailure;
    },
  );
  let summaries = 0;
  const summarized = vi.fn();
  const provider = vi.fn(
    async (options: Parameters<MockLanguageModelV3["doStream"]>[0]) => {
      const isSummary = JSON.stringify(options.prompt).includes(
        "Compact this conversation",
      );
      if (isSummary) summaries++;
      return {
        stream: new ReadableStream<LanguageModelV3StreamPart>({
          start(controller) {
            controller.enqueue({ type: "text-start", id: "text" });
            controller.enqueue({
              type: "text-delta",
              id: "text",
              delta: isSummary ? "Short historical summary." : "Finished.",
            });
            controller.enqueue({ type: "text-end", id: "text" });
            if (isSummary && mode === "twice" && summaries === 1)
              controller.enqueue({
                type: "tool-call",
                toolName: "lookup",
                toolCallId: "summary-unexecuted",
                input: "{}",
              });
            controller.enqueue({
              type: "finish",
              finishReason: { unified: "stop", raw: "stop" },
              usage,
            });
            controller.close();
          },
        }),
      };
    },
  );
  state.model = new MockLanguageModelV3({ doStream: provider });
  const consumed = runWithStepContext(
    { sessionId: "session-usage", seedStepSeq: 2 },
    async () => {
      const stream = streamResponse({
        model: "custom:fixture:small",
        prompt: "Continue the summary.",
        tools: {
          lookup: {
            inputSchema: z.object({}),
            execute: async () => {
              throw new Error("Summary must not execute tools");
            },
          },
        },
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
        usageRecorder: record,
        onSummarized: summarized,
        silent: true,
      });
      for await (const _part of stream.fullStream) {
      }
    },
  );
  if (mode === "persist-error" || mode === "context-error") {
    await expect(consumed).rejects.toBe(persistenceFailure);
    expect(provider).toHaveBeenCalledOnce();
    expect(record).toHaveBeenCalledOnce();
    expect(summarized).not.toHaveBeenCalled();
    return;
  }
  await consumed;
  const expectedSummaries = mode === "twice" ? 2 : 1;
  expect(summarized).toHaveBeenCalledOnce();
  expect(provider).toHaveBeenCalledTimes(expectedSummaries + 1);
  expect(record).toHaveBeenCalledTimes(expectedSummaries + 1);
  const contexts = record.mock.calls.map((call) => call[3]);
  for (const context of contexts.slice(0, expectedSummaries))
    expect(context).toEqual({
      sessionId: "session-usage",
      stepSeq: 2,
      usageKind: "summary",
      usageEventId: expect.stringMatching(/^session-usage:2:\["summary",/),
      usageKey: expect.stringMatching(/^summary:\[/),
      cacheReadTokens: 100,
      cacheWriteTokens: 10,
      occurredAt: expect.any(String),
    });
  expect(
    new Set(
      contexts
        .slice(0, expectedSummaries)
        .map((context) => context?.usageEventId),
    ).size,
  ).toBe(expectedSummaries);
  expect(contexts.at(-1)).toEqual({
    sessionId: "session-usage",
    stepSeq: 2,
    cacheReadTokens: 100,
    cacheWriteTokens: 10,
    usageEventId: "session-usage:2:0",
    occurredAt: expect.any(String),
  });
});

it("streams non-executable tool input before the provider finishes", async () => {
  const inputSeen = deferred();
  const finish = deferred();
  const execute = vi.fn(async () => "done");
  const record = vi.fn<UsageRecorder>(async () => {});
  state.model = new MockLanguageModelV3({
    doStream: async () => ({
      stream: new ReadableStream<LanguageModelV3StreamPart>({
        async start(controller) {
          controller.enqueue({
            type: "tool-input-start",
            id: "call-live",
            toolName: "hold",
          });
          controller.enqueue({
            type: "tool-input-delta",
            id: "call-live",
            delta: "{}",
          });
          await finish.promise;
          controller.enqueue({ type: "tool-input-end", id: "call-live" });
          controller.enqueue({
            type: "tool-call",
            toolCallId: "call-live",
            toolName: "hold",
            input: "{}",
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
  const stream = streamResponse({
    model: "claude-haiku-4-5",
    prompt: "Synthetic input liveness.",
    silent: true,
    usageRecorder: record,
    tools: { hold: { inputSchema: z.object({}), execute } },
  });
  const consumed = (async () => {
    for await (const part of stream.fullStream) {
      if (part.type === "tool-input-delta") inputSeen.resolve();
    }
  })();
  try {
    await Promise.race([
      inputSeen.promise,
      new Promise((_, reject) =>
        setTimeout(
          () => reject(new Error("Tool input liveness was withheld")),
          500,
        ),
      ),
    ]);
    expect(record).not.toHaveBeenCalled();
    expect(execute).not.toHaveBeenCalled();
  } finally {
    finish.resolve();
    await consumed;
  }
  expect(record).toHaveBeenCalledOnce();
  expect(execute).toHaveBeenCalledOnce();
});

it("keeps provider-executed call metadata before its result", async () => {
  const execute = vi.fn(async () => "must not execute locally");
  const record = vi.fn<UsageRecorder>(async () => {});
  state.model = new MockLanguageModelV3({
    doStream: async () => ({
      stream: new ReadableStream<LanguageModelV3StreamPart>({
        start(controller) {
          controller.enqueue({
            type: "tool-call",
            toolCallId: "provider-call",
            toolName: "lookup",
            input: '{"key":"fixture"}',
            providerExecuted: true,
          });
          controller.enqueue({
            type: "tool-result",
            toolCallId: "provider-call",
            toolName: "lookup",
            result: "found",
          });
          controller.enqueue({
            type: "finish",
            finishReason: { unified: "stop", raw: "stop" },
            usage,
          });
          controller.close();
        },
      }),
    }),
  });
  const stream = streamResponse({
    model: "claude-haiku-4-5",
    prompt: "Synthetic provider result.",
    silent: true,
    usageRecorder: record,
    tools: { lookup: { inputSchema: z.object({ key: z.string() }), execute } },
  });
  const parts = [];
  for await (const part of stream.fullStream) parts.push(part);
  expect(parts).toEqual(
    expect.arrayContaining([
      expect.objectContaining({
        type: "tool-result",
        toolCallId: "provider-call",
        input: { key: "fixture" },
        output: "found",
      }),
    ]),
  );
  expect(execute).not.toHaveBeenCalled();
  expect(record).toHaveBeenCalledOnce();
});
