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
import type { OffensiveSecurityAgentInput, TurnCandidate } from "./types";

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
  expect(order).toEqual(["usage recorded", "tool closed", "host", "resolved"]);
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

it("keeps early legacy response capture but exposes its late transcript persistence failure through drained", async () => {
  const failure = new Error("transcript commit failed");
  state.model = new MockLanguageModelV3({
    doStream: async () => resultCall(1),
  });
  let failed = false;
  const agent = makeAgent({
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
  await expect(agent.consume()).resolves.toEqual({ answer: 1 });
  await expect(agent.drained).rejects.toBe(failure);
});

it("rejects legacy response capture before tool execution when completed usage cannot persist", async () => {
  const failure = new Error("usage commit failed");
  const executeTool = vi.fn();
  state.model = new MockLanguageModelV3({
    doStream: async () => resultCall(1),
  });
  const agent = makeAgent({
    usageRecorder: async () => {
      throw failure;
    },
    toolExecutionContext: {
      run: async (call, execute) => {
        executeTool(call);
        return execute();
      },
    },
  });
  await expect(agent.consume()).rejects.toBe(failure);
  await expect(agent.drained).resolves.toBeUndefined();
  expect(executeTool).not.toHaveBeenCalled();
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

it("does not resolve an unaccepted report when natural continuations exhaust the budget", async () => {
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
  await expect(agent.consume()).rejects.toThrow("turn limit exhausted");
  expect(attempts).toBe(3);
  expect(resolve).not.toHaveBeenCalled();
});

function batchCall(calls: { id: string; name: string; input: unknown }[]) {
  return {
    stream: simulateReadableStream<LanguageModelV3StreamPart>({
      chunks: [
        { type: "stream-start", warnings: [] },
        ...calls.map((call) => ({
          type: "tool-call" as const,
          toolCallId: call.id,
          toolName: call.name,
          input: JSON.stringify(call.input),
        })),
        {
          type: "finish",
          finishReason: { unified: "tool-calls", raw: "tool_calls" },
          usage: {
            inputTokens: { total: 1, noCache: 1, cacheRead: 0, cacheWrite: 0 },
            outputTokens: { total: 1, text: 1, reasoning: undefined },
          },
        },
      ],
    }),
  };
}

function naturalStop(reason: "stop" | "length" = "stop") {
  return {
    stream: simulateReadableStream<LanguageModelV3StreamPart>({
      chunks: [
        { type: "stream-start", warnings: [] },
        { type: "text-start", id: "text" },
        { type: "text-delta", id: "text", delta: "Current progress" },
        { type: "text-end", id: "text" },
        {
          type: "finish",
          finishReason: { unified: reason, raw: reason },
          usage: {
            inputTokens: { total: 1, noCache: 1, cacheRead: 0, cacheWrite: 0 },
            outputTokens: { total: 1, text: 1, reasoning: undefined },
          },
        },
      ],
    }),
  };
}

const finishTool = () =>
  tool({
    inputSchema: z.object({ answer: z.number() }),
    execute: async (input) => input,
  });

it("retains a validated response for later explicit acceptance and allows both endings on the last step", async () => {
  const rosters: string[][] = [];
  const systems: unknown[] = [];
  state.model = new MockLanguageModelV3({
    doStream: async ({ tools, prompt }) => {
      rosters.push(tools?.map((value) => value.name) ?? []);
      systems.push(prompt.filter((message) => message.role === "system"));
      return resultCall(
        rosters.length,
        rosters.length === 1 ? "response" : "finish",
      );
    },
  });
  const agent = makeAgent({
    activeTools: ["response", "finish", "probe"],
    runEndingTools: ["finish"],
    extraTools: { finish: finishTool(), probe: finishTool() },
    stopWhen: stepCountIs(2),
    onTurnCandidate: async (candidate) =>
      candidate.completedSteps === 1
        ? {
            action: "continue",
            messages: [{ role: "user", content: "Confirm the saved result" }],
          }
        : { action: "accept", responseToolCallId: "candidate-1" },
  });
  await expect(agent.consume()).resolves.toEqual({ answer: 1 });
  expect(rosters[0]).toEqual(
    expect.arrayContaining(["response", "finish", "probe"]),
  );
  expect(rosters[1]).toEqual(expect.arrayContaining(["response", "finish"]));
  expect(rosters[1]).not.toContain("probe");
  expect(systems[1]).toEqual(systems[0]);
});

it.each([
  "missing",
  "candidate-1",
])("refuses an unavailable response selection %s", async (selected) => {
  let calls = 0;
  state.model = new MockLanguageModelV3({
    doStream: async () => resultCall(++calls),
  });
  const agent = makeAgent({
    onTurnCandidate: async (candidate) =>
      candidate.completedSteps === 1
        ? {
            action: "continue",
            messages: [{ role: "user", content: "Revise the result" }],
          }
        : { action: "accept", responseToolCallId: selected },
  });
  await expect(agent.consume()).rejects.toThrow(
    "unavailable structured response",
  );
  expect(calls).toBe(2);
});

it("never retains a response rejected by the configured validator", async () => {
  const generate = vi.fn(async () => resultCall(1));
  state.model = new MockLanguageModelV3({ doStream: generate });
  const agent = makeAgent({
    validateResponse: () => "Evidence is missing",
    stopWhen: stepCountIs(1),
    onTurnCandidate: async (candidate) => {
      expect(candidate).toMatchObject({
        kind: "tool",
        result: { success: false },
      });
      return { action: "accept", responseToolCallId: "candidate-1" };
    },
  });
  await expect(agent.consume()).rejects.toThrow(
    "unavailable structured response",
  );
  expect(generate).toHaveBeenCalledTimes(1);
});

it.each([
  { hosted: false, rejection: "schema" },
  { hosted: true, rejection: "schema" },
  { hosted: false, rejection: "semantic" },
  { hosted: true, rejection: "semantic" },
])("corrects a $rejection response refusal before default acceptance (hosted=$hosted)", async ({
  hosted,
  rejection,
}) => {
  let calls = 0;
  state.model = new MockLanguageModelV3({
    doStream: async () => {
      calls++;
      return calls === 1 && rejection === "schema"
        ? batchCall([
            {
              id: "invalid",
              name: "response",
              input: { result: { answer: "invalid" } },
            },
          ])
        : resultCall(calls);
    },
    doGenerate: async () => {
      throw new Error("The repair did not produce a response");
    },
  });
  const hook = vi.fn(async (candidate: TurnCandidate) => {
    expect(candidate).toMatchObject({
      kind: "response",
      result: { answer: 2 },
      completedSteps: 2,
    });
    return { action: "accept" as const };
  });
  const agent = makeAgent({
    ...(hosted ? { onTurnCandidate: hook } : {}),
    validateResponse: (result) =>
      (result as { answer: number }).answer === 1
        ? "Evidence is missing; correct the result"
        : undefined,
  });
  await expect(agent.consume()).resolves.toEqual({ answer: 2 });
  expect(calls).toBe(2);
  expect(hook).toHaveBeenCalledTimes(hosted ? 1 : 0);
});

it("exposes every parallel settled outcome in call order before accepting a later standalone claim", async () => {
  let calls = 0;
  const seen: TurnCandidate[] = [];
  state.model = new MockLanguageModelV3({
    doStream: async () =>
      ++calls === 1
        ? batchCall([
            {
              id: "result",
              name: "response",
              input: { result: { answer: 42 } },
            },
            { id: "claim", name: "finish", input: { answer: 1 } },
            { id: "failed-work", name: "probe", input: { answer: 1 } },
          ])
        : batchCall([
            { id: "standalone", name: "finish", input: { answer: 2 } },
          ]),
  });
  const agent = makeAgent({
    activeTools: ["response", "finish", "probe"],
    runEndingTools: ["finish"],
    extraTools: {
      finish: finishTool(),
      probe: tool({
        inputSchema: z.object({ answer: z.number() }),
        execute: async (): Promise<string> => {
          throw new Error("Probe failed");
        },
      }),
    },
    onTurnCandidate: async (candidate) => {
      seen.push(candidate);
      return candidate.batch.calls.length > 1
        ? {
            action: "continue",
            messages: [
              { role: "user", content: "Submit the claim separately" },
            ],
          }
        : { action: "accept", responseToolCallId: "result" };
    },
  });
  await expect(agent.consume()).resolves.toEqual({ answer: 42 });
  expect(seen[0]?.batch).toMatchObject({
    step: 1,
    calls: [
      { toolCallId: "result", outcome: { type: "result" } },
      { toolCallId: "claim", outcome: { type: "result" } },
      {
        toolCallId: "failed-work",
        outcome: {
          type: "error",
          error: { name: "Error", message: "Probe failed" },
        },
      },
    ],
  });
  expect(seen[1]?.batch).toMatchObject({
    step: 2,
    calls: [{ toolCallId: "standalone" }],
  });
});

it.each([
  "throw",
  "refuse",
])("hands a %s ending outcome to the host without accepting it", async (mode) => {
  let calls = 0;
  const seen: TurnCandidate[] = [];
  state.model = new MockLanguageModelV3({
    doStream: async () => resultCall(++calls, "finish"),
  });
  const agent = makeAgent({
    responseSchema: undefined,
    activeTools: ["finish"],
    runEndingTools: ["finish"],
    extraTools: {
      finish: tool({
        inputSchema: z.object({ answer: z.number() }),
        execute: async ({ answer }) => {
          if (answer === 1) {
            if (mode === "throw") throw new Error("Write failed");
            return { recorded: false };
          }
          return { recorded: true };
        },
      }),
    },
    onTurnCandidate: async (candidate) => {
      seen.push(candidate);
      return candidate.completedSteps === 1
        ? {
            action: "continue",
            messages: [
              { role: "user", content: "Try after resolving the failure" },
            ],
          }
        : { action: "accept" };
    },
  });
  await agent.consume();
  expect(calls).toBe(2);
  expect(seen[0]).toMatchObject({
    kind: "tool",
    outcome:
      mode === "throw"
        ? { type: "error", error: { name: "Error", message: "Write failed" } }
        : { type: "result", result: { recorded: false } },
  });
  expect(seen[1]).toMatchObject({
    outcome: { type: "result", result: { recorded: true } },
  });
});

it.each([
  "stop",
  "length",
] as const)("offers a natural %s ending and honors acceptance without a correction turn", async (reason) => {
  const generate = vi.fn(async () => naturalStop(reason));
  state.model = new MockLanguageModelV3({ doStream: generate });
  const hook = vi.fn(async (candidate: TurnCandidate) => {
    expect(candidate).toMatchObject({
      kind: "stop",
      reason: "natural",
      finishReason: reason,
      text: "Current progress",
      canContinue: true,
      batch: { step: 1, calls: [] },
    });
    return { action: "accept" as const };
  });
  const agent = makeAgent({
    onTurnCandidate: hook,
    recoverIncompleteResponse: true,
  });
  await expect(agent.consume()).rejects.toThrow("without a validated response");
  expect(generate).toHaveBeenCalledTimes(1);
  expect(hook).toHaveBeenCalledTimes(1);
});

it("offers exhaustion without an ending tool and cannot extend the original cap", async () => {
  const generate = vi.fn(async () => resultCall(1, "probe"));
  state.model = new MockLanguageModelV3({ doStream: generate });
  const agent = makeAgent({
    responseSchema: undefined,
    activeTools: ["probe"],
    extraTools: { probe: finishTool() },
    stopWhen: stepCountIs(1),
    onTurnCandidate: async (candidate) => {
      expect(candidate).toMatchObject({
        kind: "stop",
        reason: "limit",
        canContinue: false,
        batch: { step: 1, calls: [{ toolName: "probe" }] },
      });
      return {
        action: "continue",
        messages: [{ role: "user", content: "One more" }],
      };
    },
  });
  await expect(agent.consume()).rejects.toThrow("turn limit exhausted");
  expect(generate).toHaveBeenCalledTimes(1);
});

it("keeps an accepted exhausted stop incomplete without adding a wrap-up turn", async () => {
  const generate = vi.fn(async () => resultCall(1, "probe"));
  state.model = new MockLanguageModelV3({ doStream: generate });
  const agent = makeAgent({
    activeTools: ["response", "probe"],
    extraTools: { probe: finishTool() },
    recoverIncompleteResponse: true,
    stopWhen: stepCountIs(1),
    onTurnCandidate: async (candidate) => {
      expect(candidate).toMatchObject({
        kind: "stop",
        reason: "limit",
        canContinue: false,
      });
      return { action: "accept" };
    },
  });
  await expect(agent.consume()).rejects.toThrow("without a validated response");
  expect(generate).toHaveBeenCalledTimes(1);
});

it("does not retain a validated response whose tool closure failed", async () => {
  const generate = vi.fn(async () => resultCall(1));
  state.model = new MockLanguageModelV3({ doStream: generate });
  const agent = makeAgent({
    toolExecutionContext: {
      run: async (_call, execute) => execute(),
      finish: async () => {
        throw new Error("Tool commit failed");
      },
    },
    onTurnCandidate: async (candidate) => {
      expect(candidate).toMatchObject({
        kind: "tool",
        outcome: { type: "error", error: { message: "Tool commit failed" } },
      });
      return { action: "accept", responseToolCallId: "candidate-1" };
    },
  });
  await expect(agent.consume()).rejects.toThrow(
    "unavailable structured response",
  );
  expect(generate).toHaveBeenCalledTimes(1);
});

it("counts ordinary work before the final batch and preserves counts across host continuations", async () => {
  let calls = 0;
  const rosters: string[][] = [];
  const seen: TurnCandidate[] = [];
  state.model = new MockLanguageModelV3({
    doStream: async ({ tools }) => {
      rosters.push(tools?.map((value) => value.name) ?? []);
      return resultCall(++calls, calls === 1 ? "probe" : "finish");
    },
  });
  const agent = makeAgent({
    responseSchema: undefined,
    activeTools: ["probe", "finish"],
    runEndingTools: ["finish"],
    extraTools: { probe: finishTool(), finish: finishTool() },
    stopWhen: stepCountIs(4),
    onTurnCandidate: async (candidate) => {
      seen.push(candidate);
      return seen.length === 1
        ? {
            action: "continue",
            messages: [{ role: "user", content: "Confirm the result" }],
          }
        : { action: "accept" };
    },
  });
  await agent.consume();
  expect(rosters[2]).toContain("probe");
  expect(seen).toMatchObject([
    {
      completedSteps: 2,
      toolCallCounts: { probe: 1, finish: 1 },
      batch: { calls: [{ toolName: "finish" }] },
    },
    {
      completedSteps: 3,
      toolCallCounts: { probe: 1, finish: 2 },
      batch: { calls: [{ toolName: "finish" }] },
    },
  ]);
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

it.each([
  false,
  true,
])("offers the same last-step tools after cold resume as uninterrupted work (native=%s)", async (native) => {
  const config: NativeAgentConfig = {
    name: "remaining-step-fixture",
    description: "Synthetic budget fixture",
    tools: [],
    skills: [],
    limits: { steps: 3 },
    reportError: false,
    prompt: { system: "Fixed system", task: () => "Original task" },
    output: z.object({ answer: z.number() }),
  };
  async function run(consumedBeforeStart: number) {
    let consumed = consumedBeforeStart;
    const rosters: string[][] = [];
    state.model = new MockLanguageModelV3({
      doStream: async ({ tools }) => {
        rosters.push((tools ?? []).map((tool) => tool.name));
        return resultCall(consumed + 1);
      },
    });
    const agent = makeAgent(
      {
        activeTools: ["remember", "response"],
        extraTools: {
          remember: tool({
            inputSchema: z.object({ note: z.string() }),
            execute: async ({ note }) => note,
          }),
        },
        remainingPrimarySteps: () => 3 - consumed,
        usageRecorder: async (_model, _inputTokens, _outputTokens, context) => {
          if (!context?.usageKind) consumed += 1;
        },
        onTurnCandidate: async (candidate) => {
          expect(candidate.canContinue).toBe(consumed < 3);
          return consumed < 3
            ? {
                action: "continue",
                messages: [{ role: "user", content: "Continue" }],
              }
            : { action: "accept" };
        },
        ...(consumedBeforeStart
          ? {
              messages: [
                { role: "user", content: "Original task" },
                { role: "assistant", content: "Two completed steps" },
                { role: "user", content: "Continue" },
              ],
            }
          : {}),
      },
      native ? config : undefined,
    );
    await expect(agent.consume()).resolves.toEqual({ answer: 3 });
    await agent.drained;
    expect(consumed).toBe(3);
    return rosters;
  }
  const uninterrupted = await run(0);
  const cold = await run(2);
  expect(uninterrupted).toEqual([
    ["remember", "response"],
    ["remember", "response"],
    ["response"],
  ]);
  expect(cold).toEqual([uninterrupted[2]]);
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
