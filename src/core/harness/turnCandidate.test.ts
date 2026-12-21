import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { LanguageModelV3StreamPart } from "@ai-sdk/provider";
import { simulateReadableStream, stepCountIs, tool } from "ai";
import { MockLanguageModelV3 } from "ai/test";
import { afterEach, expect, it, vi } from "vitest";
import { z } from "zod";
import type { NativeAgentConfig } from "../registry/agentConfig";
import {
  type AgentFromConfigOptions,
  createAgentFromConfig,
} from "./agentRunner";
import { AgentMessageWriter } from "./messagePersistence";
import { OffensiveSecurityAgent } from "./offensiveSecurityAgent";
import type { OffensiveSecurityAgentInput } from "./types";

const state: { model?: MockLanguageModelV3 } = {};
vi.mock("../ai/utils", async () => ({
  ...(await vi.importActual<typeof import("../ai/utils")>("../ai/utils")),
  getProviderModel: () => state.model,
}));
const fixtures: { root: string; agent: OffensiveSecurityAgent<unknown> }[] = [];
afterEach(async () => {
  for (const { root, agent } of fixtures.splice(0)) {
    await agent.drained.catch(() => {});
    rmSync(root, { recursive: true, force: true });
  }
});
function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (error: unknown) => void;
  const promise = new Promise<T>((yes, no) => {
    resolve = yes;
    reject = no;
  });
  return { promise, resolve, reject };
}
function resultCall(index: number, name = "response") {
  return {
    stream: simulateReadableStream<LanguageModelV3StreamPart>({
      chunks: [
        { type: "stream-start", warnings: [] },
        {
          type: "tool-call",
          toolCallId: `candidate-${index}`,
          toolName: name,
          input: JSON.stringify(
            name === "response"
              ? { result: { answer: index } }
              : { answer: index },
          ),
        },
        {
          type: "finish",
          finishReason: { unified: "tool-calls", raw: "tool_calls" },
          usage: {
            inputTokens: {
              total: 100,
              noCache: 100,
              cacheRead: 0,
              cacheWrite: 0,
            },
            outputTokens: { total: 10, text: 10, reasoning: undefined },
          },
        },
      ],
    }),
  };
}
function makeAgent(
  extra: Partial<OffensiveSecurityAgentInput<unknown> & AgentFromConfigOptions>,
  config?: NativeAgentConfig,
) {
  const root = mkdtempSync(join(tmpdir(), "apex-candidate-"));
  const options = {
    prompt: "Original task",
    system: "Fixed system",
    model: "claude-haiku-4-5",
    toolProtocol: "direct",
    activeTools: ["response"],
    responseSchema: z.object({ answer: z.number() }),
    stopWhen: stepCountIs(3),
    session: {
      id: "ses_candidate",
      version: "1",
      time: { created: 0, updated: 0 },
      rootPath: root,
      targets: [],
      pocsPath: join(root, "pocs"),
      findingsPath: join(root, "findings"),
      logsPath: join(root, "logs"),
      scratchpadPath: root,
    },
    ...extra,
  } satisfies OffensiveSecurityAgentInput<unknown> & AgentFromConfigOptions;
  const agent = config
    ? createAgentFromConfig(config, {}, options)
    : new OffensiveSecurityAgent(options);
  fixtures.push({ root, agent });
  return agent;
}

it("does not return a structured response until the host accepts its settled candidate", async () => {
  const seen = deferred<void>();
  const acknowledgment = deferred<{ action: "accept" }>();
  const usage = vi.fn(async () => {});
  state.model = new MockLanguageModelV3({
    doStream: async () => resultCall(1),
  });
  const hook = vi.fn(async () => {
    seen.resolve();
    return acknowledgment.promise;
  });
  const agent = makeAgent({ onTurnCandidate: hook, usageRecorder: usage });
  let returned = false;
  const consume = agent.consume().then((value) => {
    returned = true;
    return value;
  });
  await Promise.race([seen.promise, consume]);
  expect(hook).toHaveBeenCalledTimes(1);
  expect(usage).toHaveBeenCalledTimes(1);
  expect(returned).toBe(false);
  acknowledgment.resolve({ action: "accept" });
  await expect(consume).resolves.toEqual({ answer: 1 });
});

it.each([
  "response",
  "write_report",
])("continues across %s with its history and the same model-step budget", async (name) => {
  const prompts: unknown[] = [];
  const systems: unknown[] = [];
  const rosters: unknown[] = [];
  const candidates: unknown[] = [];
  state.model = new MockLanguageModelV3({
    doStream: async ({ prompt, tools }) => {
      prompts.push(prompt);
      systems.push(prompt.filter((message) => message.role === "system"));
      rosters.push(tools);
      return resultCall(prompts.length, name);
    },
  });
  const agent = makeAgent({
    ...(name === "write_report"
      ? {
          responseSchema: undefined,
          activeTools: [name],
          runEndingTools: [name],
          extraTools: {
            [name]: tool({
              inputSchema: z.object({ answer: z.number() }),
              execute: async (input) => input,
            }),
          },
        }
      : {}),
    stopWhen: stepCountIs(2),
    onTurnCandidate: async (candidate) => {
      candidates.push(candidate);
      return candidate.completedSteps === 1
        ? {
            action: "continue",
            messages: [{ role: "user", content: "Finish the remaining work" }],
          }
        : { action: "accept" };
    },
  });
  await agent.consume();
  expect(prompts).toHaveLength(2);
  expect(systems[1]).toEqual(systems[0]);
  expect(rosters[1]).toEqual(rosters[0]);
  expect(JSON.stringify(prompts[1]).match(/Original task/g)).toHaveLength(1);
  expect(JSON.stringify(prompts[1])).toContain("candidate-1");
  expect(JSON.stringify(prompts[1])).toContain("Finish the remaining work");
  expect(candidates).toEqual([
    expect.objectContaining({
      toolCallId: "candidate-1",
      completedSteps: 1,
      canContinue: true,
    }),
    expect.objectContaining({
      toolCallId: "candidate-2",
      completedSteps: 2,
      canContinue: false,
    }),
  ]);
});

it("propagates a failed host settlement without retrying inference", async () => {
  const failure = new Error("Host rate limit while writing candidate");
  const model = vi.fn(async () => resultCall(1));
  state.model = new MockLanguageModelV3({ doStream: model });
  const hook = vi.fn(async () => {
    throw failure;
  });
  const agent = makeAgent({ onTurnCandidate: hook });
  await expect(agent.consume()).rejects.toBe(failure);
  expect(model).toHaveBeenCalledTimes(1);
  expect(hook).toHaveBeenCalledTimes(1);
});

it("refuses another turn when the original step limit is exhausted", async () => {
  const model = vi.fn(async () => resultCall(1));
  state.model = new MockLanguageModelV3({ doStream: model });
  const agent = makeAgent({
    stopWhen: stepCountIs(1),
    onTurnCandidate: async (candidate) => {
      expect(candidate.canContinue).toBe(false);
      return {
        action: "continue",
        messages: [{ role: "user", content: "Again" }],
      };
    },
  });
  await expect(agent.consume()).rejects.toThrow("Agent turn limit exhausted");
  expect(model).toHaveBeenCalledTimes(1);
});

it("waits for pending host work on Stop, then refuses its late acceptance", async () => {
  const controller = new AbortController();
  const entered = deferred<void>();
  const acknowledgment = deferred<{ action: "accept" }>();
  state.model = new MockLanguageModelV3({
    doStream: async () => resultCall(1),
  });
  const agent = makeAgent({
    abortSignal: controller.signal,
    onTurnCandidate: async () => {
      entered.resolve();
      return acknowledgment.promise;
    },
  });
  const consume = agent.consume();
  const failure = new Error("Stopped by user");
  const rejected = expect(consume).rejects.toBe(failure);
  await entered.promise;
  controller.abort(failure);
  acknowledgment.resolve({ action: "accept" });
  await rejected;
});

it("awaits tool closure and usage before asking the host to accept", async () => {
  const order: string[] = [];
  state.model = new MockLanguageModelV3({
    doStream: async () => resultCall(1),
  });
  const agent = makeAgent({
    toolExecutionContext: {
      run: async (_call, execute) => execute(),
      finish: async () => {
        order.push("tool closed");
      },
    },
    usageRecorder: async () => {
      order.push("usage recorded");
    },
    onTurnCandidate: async () => {
      order.push("host");
      return { action: "accept" };
    },
    resolveResult: async (stream, result) => {
      await stream.response;
      order.push("resolved");
      return result;
    },
  });
  await expect(agent.consume()).resolves.toEqual({ answer: 1 });
  expect(order).toEqual(["tool closed", "usage recorded", "host", "resolved"]);
});

it("keeps restored tracker state through host continuations without re-emitting recorded events", async () => {
  const checked: string[][] = [];
  let calls = 0;
  state.model = new MockLanguageModelV3({
    doStream: async () => resultCall(++calls),
  });
  const config: NativeAgentConfig = {
    name: "candidate-fixture",
    description: "Fixture",
    tools: [],
    skills: [],
    limits: { steps: 3 },
    reportError: false,
    prompt: { system: "Fixed system", task: () => "Original task" },
    output: z.object({ answer: z.number() }),
    hooks: {
      validateResponse: (_input, _answer, run) => {
        if (!run) throw new Error("Missing run context");
        checked.push(run.toolCalls().map((call) => call.toolCallId));
        return undefined;
      },
    },
  };
  const agent = makeAgent(
    {
      messages: [{ role: "user", content: "Compacted prior work" }],
      recordedEvents: [
        {
          event: "tool-result",
          payload: {
            toolCallId: "before-compaction",
            toolName: "http_request",
            result: { success: true, status: 200 },
          },
        },
      ],
      onTurnCandidate: async (candidate) =>
        candidate.completedSteps === 1
          ? {
              action: "continue",
              messages: [{ role: "user", content: "Continue" }],
            }
          : { action: "accept" },
    },
    config,
  );
  const emitted: string[] = [];
  agent.eventBus.on("tool-result", (event) => emitted.push(event.toolCallId));
  await expect(agent.consume()).resolves.toEqual({ answer: 2 });
  expect(checked).toEqual([
    ["before-compaction"],
    ["before-compaction", "candidate-1"],
  ]);
  expect(emitted).toEqual(["candidate-1", "candidate-2"]);
});

it("cannot accept after its unchanged deadline signal expires during host work", async () => {
  const controller = new AbortController();
  const failure = new Error("Original deadline exhausted");
  const model = vi.fn(async () => resultCall(1));
  state.model = new MockLanguageModelV3({ doStream: model });
  const agent = makeAgent({
    abortSignal: controller.signal,
    onTurnCandidate: async () => {
      controller.abort(failure);
      return {
        action: "continue",
        messages: [{ role: "user", content: "Again" }],
      };
    },
  });
  await expect(agent.consume()).rejects.toBe(failure);
  expect(model).toHaveBeenCalledTimes(1);
});

it("does not hand a candidate to the host after its transcript commit fails", async () => {
  const failure = new Error("Transcript commit failed");
  let failed = false;
  state.model = new MockLanguageModelV3({
    doStream: async () => resultCall(1),
  });
  const hook = vi.fn(async () => ({ action: "accept" as const }));
  const agent = makeAgent({
    onTurnCandidate: hook,
    contextRecorder: {
      checkpoint: async ({ messages }) => {
        if (messages.some((message) => message.role === "tool")) {
          failed = true;
          throw failure;
        }
      },
      flush: async () => {
        if (failed) throw failure;
      },
      latest: () => undefined,
    },
  });
  await expect(agent.consume()).rejects.toBe(failure);
  expect(hook).not.toHaveBeenCalled();
});

it("does not hand a candidate to the host when recording its usage fails", async () => {
  const failure = new Error("Usage commit failed");
  state.model = new MockLanguageModelV3({
    doStream: async () => resultCall(1),
  });
  const hook = vi.fn(async () => ({ action: "accept" as const }));
  const agent = makeAgent({
    onTurnCandidate: hook,
    usageRecorder: async () => {
      throw failure;
    },
  });
  await expect(agent.consume()).rejects.toBe(failure);
  expect(hook).not.toHaveBeenCalled();
});

it("does not retry a failed host acknowledgment from a continued turn", async () => {
  const failure = new Error("Host rate limit during continued acceptance");
  let calls = 0;
  state.model = new MockLanguageModelV3({
    doStream: async () => resultCall(++calls),
  });
  const agent = makeAgent({
    onTurnCandidate: async (candidate) => {
      if (candidate.completedSteps === 1)
        return {
          action: "continue",
          messages: [{ role: "user", content: "Continue" }],
        };
      if (candidate.completedSteps === 2) throw failure;
      return { action: "accept" };
    },
  });
  await expect(agent.consume()).rejects.toBe(failure);
  expect(calls).toBe(2);
});

it.each([
  "transcript",
  "usage",
])("keeps early legacy response capture but exposes its late %s persistence failure through drained", async (kind) => {
  const failure = new Error(`${kind} commit failed`);
  state.model = new MockLanguageModelV3({
    doStream: async () => resultCall(1),
  });
  let failed = false;
  const agent = makeAgent(
    kind === "usage"
      ? {
          usageRecorder: async () => {
            throw failure;
          },
        }
      : {
          contextRecorder: {
            checkpoint: async ({ messages }) => {
              if (messages.some((message) => message.role === "tool")) {
                failed = true;
                throw failure;
              }
            },
            flush: async () => {
              if (failed) throw failure;
            },
            latest: () => undefined,
          },
        },
  );
  await expect(agent.consume()).resolves.toEqual({ answer: 1 });
  await expect(agent.drained).rejects.toBe(failure);
});

it.each([
  "messages.json",
  "events.jsonl",
])("keeps the early response but rejects drained when writing %s fails", async (filename) => {
  state.model = new MockLanguageModelV3({
    doStream: async () => resultCall(1),
  });
  const agent = makeAgent({});
  const fixture = fixtures.at(-1);
  if (!fixture) throw new Error("Missing agent fixture");
  const path = join(fixture.root, filename);
  mkdirSync(path);

  await expect(agent.consume()).resolves.toEqual({ answer: 1 });
  await expect(agent.drained).rejects.toMatchObject({
    code: "EISDIR",
    path,
  });
  expect(agent.historySaveFailed).toBe(true);
});

it("refuses host acceptance after a final local transcript write fails", async () => {
  const failure = new Error("local transcript disk full");
  const write = vi
    .spyOn(AgentMessageWriter.prototype, "enqueueWrite")
    .mockRejectedValue(failure);
  const hook = vi.fn(async () => ({ action: "accept" as const }));
  state.model = new MockLanguageModelV3({
    doStream: async () => resultCall(1),
  });
  try {
    await expect(makeAgent({ onTurnCandidate: hook }).consume()).rejects.toBe(
      failure,
    );
    expect(hook).not.toHaveBeenCalled();
  } finally {
    write.mockRestore();
  }
});

it("does not resolve an unaccepted report after the continuation ends without resubmission", async () => {
  let attempts = 0;
  state.model = new MockLanguageModelV3({
    doStream: async () =>
      ++attempts === 1
        ? resultCall(1, "write_report")
        : {
            stream: simulateReadableStream<LanguageModelV3StreamPart>({
              chunks: [
                { type: "stream-start", warnings: [] },
                {
                  type: "finish",
                  finishReason: { unified: "stop", raw: "stop" },
                  usage: {
                    inputTokens: {
                      total: 1,
                      noCache: 1,
                      cacheRead: 0,
                      cacheWrite: 0,
                    },
                    outputTokens: { total: 1, text: 1, reasoning: undefined },
                  },
                },
              ],
            }),
          },
  });
  const resolve = vi.fn(async () => ({ report: "unaccepted" }));
  const agent = makeAgent({
    responseSchema: undefined,
    activeTools: ["write_report"],
    runEndingTools: ["write_report"],
    extraTools: {
      write_report: tool({
        inputSchema: z.object({ answer: z.number() }),
        execute: async (input) => input,
      }),
    },
    resolveResult: resolve,
    onTurnCandidate: async () => ({
      action: "continue",
      messages: [{ role: "user", content: "Revise the report" }],
    }),
  });
  await expect(agent.consume()).rejects.toThrow("accepted");
  expect(resolve).not.toHaveBeenCalled();
});

it("refuses host acceptance when the final host callback rejects", async () => {
  const failure = new Error("finish persistence failed");
  const hook = vi.fn(async () => ({ action: "accept" as const }));
  state.model = new MockLanguageModelV3({
    doStream: async () => resultCall(1),
  });
  const agent = makeAgent({
    onTurnCandidate: hook,
    onFinish: async () => {
      throw failure;
    },
  });
  await expect(agent.consume()).rejects.toBe(failure);
  expect(hook).not.toHaveBeenCalled();
});

it("does not start the host callback after a Stop during the recorder flush", async () => {
  const controller = new AbortController();
  const failure = new Error("Stopped by user");
  const hook = vi.fn(async () => ({ action: "accept" as const }));
  state.model = new MockLanguageModelV3({
    doStream: async () => resultCall(1),
  });
  const agent = makeAgent({
    abortSignal: controller.signal,
    onTurnCandidate: hook,
    toolExecutionRecorder: {
      beforeExecute: async () => ({ kind: "execute" }),
      settle: async () => {},
      unknown: async () => {},
      flush: async () => {
        controller.abort(failure);
      },
    },
  });
  await expect(agent.consume()).rejects.toBe(failure);
  expect(hook).not.toHaveBeenCalled();
});

it("refuses host acceptance when an event missed its log", async () => {
  const lost = vi
    .spyOn(AgentMessageWriter.prototype, "eventsLost", "get")
    .mockReturnValue(true);
  const hook = vi.fn(async () => ({ action: "accept" as const }));
  state.model = new MockLanguageModelV3({
    doStream: async () => resultCall(1),
  });
  try {
    await expect(
      makeAgent({ onTurnCandidate: hook }).consume(),
    ).rejects.toThrow("event log is incomplete");
    expect(hook).not.toHaveBeenCalled();
  } finally {
    lost.mockRestore();
  }
});

it("reports a resolver failure to the caller without an unhandled rejection", async () => {
  const failure = new Error("resolver failed");
  const unhandled: unknown[] = [];
  const onUnhandled = (reason: unknown) => unhandled.push(reason);
  process.on("unhandledRejection", onUnhandled);
  const proto = OffensiveSecurityAgent.prototype as unknown as {
    finalizeRun: (...args: unknown[]) => Promise<unknown>;
  };
  const finalizeRun = proto.finalizeRun;
  const slowTeardown = vi
    .spyOn(proto, "finalizeRun")
    .mockImplementation(async function (this: unknown, ...args: unknown[]) {
      await new Promise((resolve) => setTimeout(resolve, 20));
      return finalizeRun.apply(this, args);
    });
  state.model = new MockLanguageModelV3({
    doStream: async () => resultCall(1),
  });
  try {
    const agent = makeAgent({
      onTurnCandidate: async () => ({ action: "accept" as const }),
      resolveResult: () => {
        throw failure;
      },
    });
    await expect(agent.consume()).rejects.toBe(failure);
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(unhandled).toEqual([]);
  } finally {
    slowTeardown.mockRestore();
    process.off("unhandledRejection", onUnhandled);
  }
});
