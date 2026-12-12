import type { LanguageModelMiddleware } from "ai";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";

interface FakeAgent {
  definition: { activeTools: (...args: unknown[]) => string[] };
  opts: Record<string, unknown> & {
    eventBus: AgentEventBus;
    subagentId: string;
    abortSignal: AbortSignal;
    languageModelMiddleware?: LanguageModelMiddleware[];
  };
}

let agents: FakeAgent[] = [];
let consume: (agent: FakeAgent) => Promise<unknown> = async () => "done";

vi.mock("./agentRuntime", () => ({
  AgentRuntime: class {
    drained = Promise.resolve();
    private readonly self: FakeAgent;
    constructor(definition: FakeAgent["definition"], opts: FakeAgent["opts"]) {
      this.self = { definition, opts };
      agents.push(this.self);
    }
    consume() {
      return consume(this.self);
    }
  },
}));

import type { ConnectorToolProvider } from "../connectors";
import { AgentEventBus } from "../eventBus";
import type { Names, NativeAgentConfig } from "../registry/agentConfig";
import { EMPTY_REGISTRIES, extendRegistries } from "../registry/registry";
import type { SessionInfo } from "../session";
import {
  AgentSpawnError,
  type ChildDeadlineResult,
  createInProcessSubagentSpawner,
  isChildDeadlineResult,
  type SubagentSpawner,
  WRAP_UP_INSTRUCTION,
} from "./subagentSpawner";

function config(
  overrides: Partial<NativeAgentConfig<Names>> = {},
): NativeAgentConfig<Names> {
  return {
    name: "worker",
    description: "Tests one objective.",
    prompt: {
      system: "You test.",
      task: (input) => `Target: ${(input as { target: string }).target}`,
    },
    input: z.object({ target: z.string() }),
    tools: ["http_request"],
    skills: [],
    limits: { steps: 5 },
    ...overrides,
  };
}

function spawnerFor(...configs: NativeAgentConfig<Names>[]): SubagentSpawner {
  const registries = extendRegistries(
    EMPTY_REGISTRIES,
    {
      tools: [{ name: "http_request", effect: "sandbox", toolset: "http" }],
      agents: configs,
    },
    "console",
  );
  return createInProcessSubagentSpawner(undefined, {
    agents: registries.agents,
    deadlineTimings: { wrapUpGraceMs: 60_000, toolDrainMs: 120_000 },
  });
}

const connectors: ConnectorToolProvider = {
  list: async () => [],
  invoke: async () => ({ output: null }),
};

function spawn(
  spawner: SubagentSpawner,
  opts: { agent?: string; input?: unknown; parentBus?: AgentEventBus } = {},
) {
  return spawner.spawn<unknown>({
    spec: {
      type: "agent",
      agent: opts.agent ?? "worker",
      task: "Test the login form.",
      input:
        "input" in opts ? opts.input : { target: "https://app.example.test" },
    },
    runtime: {
      session: { id: "ses_parent" } as SessionInfo,
      model: "test-model",
      connectorTools: connectors,
    },
    parentBus: opts.parentBus,
    subagentId: "ses_child",
  });
}

function waitForAbort(agent: FakeAgent): Promise<never> {
  return new Promise((_, reject) => {
    agent.opts.abortSignal.addEventListener("abort", () =>
      reject(agent.opts.abortSignal.reason),
    );
  });
}

function wrapUp(agent: FakeAgent) {
  const middleware = agent.opts.languageModelMiddleware?.at(-1);
  const params = {
    prompt: [{ role: "user", content: [{ type: "text", text: "go" }] }],
    tools: [{ type: "function", name: "http_request" }],
  };
  return middleware?.transformParams?.({
    params,
    type: "stream",
    model: {},
  } as never) as Promise<{ prompt: unknown[] }>;
}

beforeEach(() => {
  agents = [];
  consume = async () => "done";
});

afterEach(() => {
  vi.useRealTimers();
});

describe("spawning by name", () => {
  it("builds a native config's child from its prompt, tools and input", async () => {
    const spawner = spawnerFor(config({ agents: ["worker"] }));
    expect(await spawn(spawner)).toBe("done");
    const [agent] = agents;
    expect(agent?.definition.activeTools()).toEqual([
      "http_request",
      "spawn_agent",
    ]);
    expect(agent?.definition).toMatchObject({ name: "worker" });
    expect(
      (agent?.definition as unknown as { prompt: () => string }).prompt(),
    ).toBe("Target: https://app.example.test\n\nTest the login form.");
    expect(
      (agent?.opts.spawnableAgents as { name: string }[]).map((a) => a.name),
    ).toEqual(["worker"]);
    expect(agent?.opts.subagentId).toBe("ses_child");
  });

  it("gives a native child the spawner that resolved it, so its own spawns use the same registry", async () => {
    const spawner = spawnerFor(config({ agents: ["worker"] }));
    await spawn(spawner);
    const child = agents[0]?.opts.subagentSpawner as SubagentSpawner;
    expect(child).toBe(spawner);
    expect(await spawn(child)).toBe("done");
    expect(agents).toHaveLength(2);
  });

  it("rejects unknown agents and invalid input before announcing a child", async () => {
    const parentBus = new AgentEventBus();
    const spawned = vi.fn();
    parentBus.on("subagent-spawn", spawned);
    const spawner = spawnerFor(config());
    await expect(spawn(spawner, { agent: "nope", parentBus })).rejects.toThrow(
      AgentSpawnError,
    );
    await expect(
      spawn(spawner, { input: { target: 42 }, parentBus }),
    ).rejects.toThrow('Invalid input for agent "worker"');
    await expect(
      spawn(spawner, { input: undefined, parentBus }),
    ).rejects.toThrow(AgentSpawnError);
    expect(spawned).not.toHaveBeenCalled();
    expect(agents).toEqual([]);
  });

  it("gives the child its parent's connector tools only when its config inherits them", async () => {
    await spawn(spawnerFor(config({ connectors: "inherit" })));
    await spawn(spawnerFor(config({ connectors: "none" })));
    await spawn(spawnerFor(config()));
    expect(agents.map((agent) => agent.opts.connectorTools)).toEqual([
      connectors,
      undefined,
      undefined,
    ]);
  });

  it("applies no deadline when the config sets no time budget", async () => {
    await spawn(spawnerFor(config()));
    expect(agents[0]?.opts.languageModelMiddleware).toBeUndefined();
    expect(agents[0]?.opts.abortSignal).toBeUndefined();
  });
});

describe("deadlines", () => {
  it("wrap-up: tells the child to finish, lets an in-flight tool call complete, then stops", async () => {
    vi.useFakeTimers();
    const order: string[] = [];
    let finishTool!: () => void;
    consume = async (agent) => {
      const { eventBus: bus, subagentId } = agent.opts;
      bus.emit("text-delta", { text: "Login form accepts SQL. ", subagentId });
      bus.emit("tool-call-complete", {
        toolCallId: "save",
        toolName: "document_vulnerability",
        args: {},
        subagentId,
      });
      finishTool = () => {
        order.push("tool-result");
        bus.emit("tool-result", {
          toolCallId: "save",
          toolName: "document_vulnerability",
          result: { success: true },
          subagentId,
        });
      };
      agent.opts.abortSignal.addEventListener("abort", () =>
        order.push("abort"),
      );
      return waitForAbort(agent);
    };
    const pending = spawn(
      spawnerFor(config({ limits: { steps: 5, timeMinutes: 1 } })),
    );
    await vi.advanceTimersByTimeAsync(0);
    const [agent] = agents as [FakeAgent];

    expect((await wrapUp(agent)).prompt).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(60_000);
    const wrapped = await wrapUp(agent);
    expect(wrapped.prompt.at(-1)).toEqual({
      role: "user",
      content: [{ type: "text", text: WRAP_UP_INSTRUCTION }],
    });

    await vi.advanceTimersByTimeAsync(60_000);
    expect(agent.opts.abortSignal.aborted).toBe(false);
    finishTool();
    const result = (await pending) as ChildDeadlineResult;

    expect(order).toEqual(["tool-result", "abort"]);
    expect(isChildDeadlineResult(result)).toBe(true);
    expect(result).toMatchObject({
      agent: "worker",
      timeMinutes: 1,
      onDeadline: "wrap-up",
      output: "Login form accepts SQL. ",
    });
    expect(result.message).toBe(
      "worker stopped at its time budget of 1 minute. It was told to wrap up and stopped 1 minute later. Its tool calls were allowed to finish. Returned: its partial output (24 characters).",
    );
  });

  it("wrap-up: a child that finishes in the grace period returns its own result", async () => {
    vi.useFakeTimers();
    consume = (agent) =>
      new Promise((resolve) => {
        setTimeout(() => resolve({ verdict: "done" }), 90_000);
        agent.opts.abortSignal.addEventListener("abort", () =>
          resolve("aborted"),
        );
      });
    const pending = spawn(
      spawnerFor(config({ limits: { steps: 5, timeMinutes: 1 } })),
    );
    await vi.advanceTimersByTimeAsync(90_000);
    expect(await pending).toEqual({ verdict: "done" });
  });

  it("stop: aborts at the budget, cancelling in-flight calls, and returns the last checkpoint", async () => {
    vi.useFakeTimers();
    consume = async (agent) => {
      const { eventBus: bus, subagentId } = agent.opts;
      bus.emit("tool-call-complete", {
        toolCallId: "cp",
        toolName: "checkpoint_state",
        args: { assessment: "Login is rate limited." },
        subagentId,
      });
      bus.emit("tool-result", {
        toolCallId: "cp",
        toolName: "checkpoint_state",
        result: "Checkpoint recorded.",
        subagentId,
      });
      bus.emit("tool-call-complete", {
        toolCallId: "cmd",
        toolName: "execute_command",
        args: {},
        subagentId,
      });
      return waitForAbort(agent);
    };
    const pending = spawn(
      spawnerFor(
        config({ limits: { steps: 5, timeMinutes: 2, onDeadline: "stop" } }),
      ),
    );
    await vi.advanceTimersByTimeAsync(120_000);
    const result = (await pending) as ChildDeadlineResult;
    expect(agents[0]?.opts.abortSignal.aborted).toBe(true);
    expect(result).toMatchObject({
      onDeadline: "stop",
      checkpoint: { assessment: "Login is rate limited." },
    });
    expect(result.output).toBeUndefined();
    expect(result.message).toBe(
      "worker stopped at its time budget of 2 minutes. It was stopped immediately. 1 in-flight tool call was cancelled. Returned: its last checkpoint.",
    );
  });

  it("stop: reports the child as failed on the parent bus", async () => {
    vi.useFakeTimers();
    consume = waitForAbort;
    const parentBus = new AgentEventBus();
    const completed: string[] = [];
    parentBus.on("subagent-complete", (event) => completed.push(event.status));
    const pending = spawn(
      spawnerFor(
        config({ limits: { steps: 5, timeMinutes: 2, onDeadline: "stop" } }),
      ),
      { parentBus },
    );
    await vi.advanceTimersByTimeAsync(120_000);
    await pending;
    expect(completed).toEqual(["failed"]);
  });

  it("keeps the last confirmed checkpoint when a later checkpoint call never ran", async () => {
    vi.useFakeTimers();
    consume = async (agent) => {
      const { eventBus: bus, subagentId } = agent.opts;
      bus.emit("tool-call-complete", {
        toolCallId: "cp1",
        toolName: "checkpoint_state",
        args: { assessment: "Login is rate limited." },
        subagentId,
      });
      bus.emit("tool-result", {
        toolCallId: "cp1",
        toolName: "checkpoint_state",
        result: "Checkpoint recorded.",
        subagentId,
      });
      bus.emit("tool-call-complete", {
        toolCallId: "cp2",
        toolName: "checkpoint_state",
        args: { assessment: 42 },
        subagentId,
      });
      bus.emit("tool-result", {
        toolCallId: "cp2",
        toolName: "checkpoint_state",
        result: { type: "error-text", value: "Tool call failed" },
        subagentId,
      });
      bus.emit("tool-call-complete", {
        toolCallId: "cp3",
        toolName: "checkpoint_state",
        args: { assessment: "never ran" },
        subagentId,
      });
      return waitForAbort(agent);
    };
    const pending = spawn(
      spawnerFor(
        config({ limits: { steps: 5, timeMinutes: 2, onDeadline: "stop" } }),
      ),
    );
    await vi.advanceTimersByTimeAsync(120_000);
    expect(await pending).toMatchObject({
      checkpoint: { assessment: "Login is rate limited." },
    });
  });

  it("a parent abort still fails the child instead of reporting a deadline", async () => {
    vi.useFakeTimers();
    const parent = new AbortController();
    consume = waitForAbort;
    const spawner = spawnerFor(
      config({ limits: { steps: 5, timeMinutes: 1, onDeadline: "stop" } }),
    );
    const pending = spawner.spawn({
      spec: {
        type: "agent",
        agent: "worker",
        task: "t",
        input: { target: "https://app.example.test" },
      },
      runtime: {
        session: { id: "ses_parent" } as SessionInfo,
        model: "test-model",
        abortSignal: parent.signal,
      },
    });
    const settled = pending.catch((error: unknown) => error);
    await vi.advanceTimersByTimeAsync(0);
    parent.abort(new Error("parent cancelled"));
    expect(await settled).toEqual(new Error("parent cancelled"));
  });
});
