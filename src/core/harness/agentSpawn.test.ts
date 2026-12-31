import {
  hasToolCall,
  type LanguageModelMiddleware,
  type OnStepFinishEvent,
  type StreamTextOnStepFinishCallback,
  type ToolSet,
  tool,
} from "ai";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";

interface FakeAgent {
  definition: AgentDefinition<SpecializedAgentInput, unknown, unknown>;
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
import type { FindingsRegistry } from "../findings/registry";
import {
  createGoal,
  GOAL_RULES,
  type Goal,
  type NativeGoalBinding,
} from "../goals";
import {
  type AgentRunContext,
  defineAgentConfig,
  type Names,
  type NativeAgentConfig,
} from "../registry/agentConfig";
import { EMPTY_REGISTRIES, extendRegistries } from "../registry/registry";
import type { SessionInfo } from "../session";
import type { PlaywrightMcpSession } from "../tools";
import { createAgentFromConfig } from "./agentRunner";
import {
  type NativeDefinitionOptions,
  nativeAgentDefinition,
  resolveAgentSpawn,
} from "./agentSpawn";
import type { AgentDefinition } from "./defineAgent";
import {
  AgentSpawnError,
  type ChildDeadlineResult,
  createInProcessSubagentSpawner,
  isChildDeadlineResult,
  type SpawnRuntime,
  type SubagentSpawner,
  WRAP_UP_INSTRUCTION,
} from "./subagentSpawner";
import type { SpecializedAgentInput, SystemPentestScope } from "./types";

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
  opts: {
    agent?: string;
    input?: unknown;
    parentBus?: AgentEventBus;
    runtime?: Partial<SpawnRuntime>;
  } = {},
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
      ...opts.runtime,
    },
    parentBus: opts.parentBus,
    subagentId: "ses_child",
  });
}

/** Runs the captured definition's builders the way AgentRuntime would. */
function build(agent: FakeAgent | undefined) {
  if (!agent) throw new Error("No child was built");
  const opts = agent.opts as unknown as SpecializedAgentInput;
  const state = agent.definition.createState?.(opts);
  return {
    opts,
    state,
    run: (state as { run: AgentRunContext }).run,
    activeTools: agent.definition.activeTools(opts, state),
    prompt: agent.definition.prompt(opts, state),
  };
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
    const child = build(agent);
    expect(child.activeTools).toEqual(["http_request", "spawn_agent"]);
    expect(agent?.definition).toMatchObject({ name: "worker" });
    expect(child.prompt).toBe(
      "Target: https://app.example.test\n\nTest the login form.",
    );
    expect(
      (agent?.opts.spawnableAgents as { name: string }[]).map((a) => a.name),
    ).toEqual(["worker"]);
    expect(agent?.opts.subagentId).toBe("ses_child");
  });

  it("lets an agent with children start a copy of itself, one level deeper, until the depth limit", async () => {
    const lead = config({ name: "lead", agents: ["worker"] });
    const spawner = spawnerFor(lead, config());
    const names = (agent: FakeAgent | undefined) =>
      (agent?.opts.spawnableAgents as { name: string }[]).map((a) => a.name);

    await spawn(spawner, {
      agent: "lead",
      runtime: { subagentDepth: { depth: 1, maxDepth: 2 } },
    });
    expect(agents[0]?.definition).toMatchObject({ name: "lead" });
    expect(names(agents[0])).toEqual(["worker", "lead"]);
    expect(agents[0]?.opts.subagentDepth).toEqual({ depth: 1, maxDepth: 2 });

    // The deepest level gets no children, its own copy included.
    await spawn(spawner, {
      agent: "lead",
      runtime: { subagentDepth: { depth: 2, maxDepth: 2 } },
    });
    expect(names(agents[1])).toEqual([]);

    // A config's maxSubagentDepth lowers the limit it inherits, never raises it.
    const shallow = config({
      name: "lead",
      agents: ["worker"],
      limits: { steps: 5, maxSubagentDepth: 1 },
    });
    await spawn(spawnerFor(shallow, config()), {
      agent: "lead",
      runtime: { subagentDepth: { depth: 1, maxDepth: 2 } },
    });
    expect(names(agents[2])).toEqual([]);
    expect(agents[2]?.opts.subagentDepth).toEqual({ depth: 1, maxDepth: 1 });

    // An agent with no children does not get a copy of itself either.
    await spawn(spawner);
    expect(names(agents[3])).toEqual([]);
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
    // Only the stop signal every running child carries.
    expect((agents[0]?.opts.abortSignal as AbortSignal).aborted).toBe(false);
  });
});

describe("run context", () => {
  it("passes the parent's findings registry, browser, gRPC context and system scope to the child", async () => {
    const known = [{ title: "SQL injection", endpoint: "/login" }];
    const registry = {
      getFindings: () => known,
    } as unknown as FindingsRegistry;
    const browserSession = { id: "browser" } as unknown as PlaywrightMcpSession;
    const grpc = { serviceFqn: "shop.Orders", method: "Get" } as never;
    const systemScope = { memberHosts: ["api.example.test"] } as never;
    await spawn(spawnerFor(config()), {
      runtime: {
        findingsRegistry: registry,
        browserSession,
        grpc,
        systemScope,
      },
    });
    const [agent] = agents;
    expect(agent?.opts).toMatchObject({
      findingsRegistry: registry,
      browserSession,
      grpc,
      systemScope,
    });
    const { run } = build(agent);
    expect(run).toMatchObject({
      subagentId: "ses_child",
      findingsRegistry: registry,
      browserSession,
      grpc,
      systemScope: systemScope as SystemPentestScope,
      knownFindings: known,
      callbackDomains: [],
    });
    expect(run.documentedFindingIds()).toEqual([]);
  });

  it("takes the run policy from the session config, never from the spawn input", async () => {
    const policyTask = config({
      prompt: {
        system: "You test.",
        task: (_input, run) =>
          `Destructive: ${run?.policy.allowDestructiveActions}, rate limits: ${run?.policy.allowRateLimitTesting}`,
      },
    });
    const forged = {
      target: "https://app.example.test",
      allowDestructiveActions: true,
      policy: { allowDestructiveActions: true, allowRateLimitTesting: true },
    };
    await spawn(spawnerFor(policyTask), { input: forged });
    await spawn(spawnerFor(policyTask), {
      input: forged,
      runtime: {
        session: {
          id: "ses_parent",
          config: {
            allowDestructiveActions: true,
            allowRateLimitTesting: true,
          },
        } as SessionInfo,
      },
    });
    const [denied, allowed] = agents.map(build);
    expect(denied?.run.policy).toEqual({
      allowDestructiveActions: false,
      allowRateLimitTesting: false,
    });
    expect(denied?.prompt).toBe(
      "Destructive: false, rate limits: false\n\nTest the login form.",
    );
    expect(allowed?.run.policy).toEqual({
      allowDestructiveActions: true,
      allowRateLimitTesting: true,
    });
  });

  it("gives a config with output the response and report_error tools", async () => {
    const output = z.object({ verdict: z.string() });
    await spawn(
      spawnerFor(config({ output, recoverIncompleteResponse: true })),
    );
    await spawn(spawnerFor(config()));
    const [structured, plain] = agents;
    const s = build(structured);
    expect(s.activeTools).toEqual(["http_request", "response", "report_error"]);
    expect(structured?.definition.responseSchema?.(s.opts, s.state)).toBe(
      output,
    );
    expect(structured?.definition.recoverIncompleteResponse).toBe(true);
    expect(
      Object.keys(structured?.definition.extraTools?.(s.opts, s.state) ?? {}),
    ).toEqual(["report_error"]);
    expect(structured?.definition.stopWhen?.(s.opts, s.state)).toHaveLength(2);

    const p = build(plain);
    expect(p.activeTools).toEqual(["http_request"]);
    expect(plain?.definition.extraTools?.(p.opts, p.state)).toBeUndefined();
    expect(plain?.definition.stopWhen?.(p.opts, p.state)).toHaveLength(1);
  });

  it("adds a hook's per-run tools and their stop condition", async () => {
    const probe = tool({
      description: "Probe",
      inputSchema: z.object({}),
      execute: async () => "ok",
    });
    const extraTools = vi.fn((_input: unknown, _run: AgentRunContext) => ({
      tools: { probe },
      stopWhen: hasToolCall("probe"),
    }));
    await spawn(spawnerFor(config({ hooks: { extraTools } })));
    const child = build(agents[0]);
    expect(extraTools).toHaveBeenCalledWith(
      { target: "https://app.example.test" },
      child.run,
    );
    expect(child.activeTools).toEqual(["http_request", "probe"]);
    expect(agents[0]?.definition.extraTools?.(child.opts, child.state)).toEqual(
      { probe },
    );
    expect(
      agents[0]?.definition.stopWhen?.(child.opts, child.state),
    ).toHaveLength(2);
  });
});

describe("host extensions", () => {
  it("lets a host add its own fields to the run context", () => {
    interface HostRun extends AgentRunContext {
      workspaceId: string;
    }
    const hosted = defineAgentConfig<
      Names,
      { target: string },
      unknown,
      HostRun
    >({
      ...config(),
      hooks: undefined,
      input: z.object({ target: z.string() }),
      prompt: {
        system: "You test.",
        task: (input, run) => `${input.target} for ${run?.workspaceId}`,
      },
    });
    const definition = nativeAgentDefinition(
      hosted,
      { target: "https://app.example.test" },
      "Go.",
      { extendRun: (run) => ({ ...run, workspaceId: "ws_1" }) as HostRun },
    );
    const opts = {
      session: { id: "ses_parent" },
      model: "test-model",
    } as SpecializedAgentInput;
    const state = definition.createState?.(opts);
    if (!state) throw new Error("A native definition always has state");
    expect(definition.prompt(opts, state)).toBe(
      "https://app.example.test for ws_1\n\nGo.",
    );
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

describe("native config capabilities", () => {
  const INPUT = { target: "https://app.example.test" };

  function definitionOf(
    overrides: Partial<NativeAgentConfig<Names>>,
    session: Partial<SessionInfo> = {},
    opts: Partial<SpecializedAgentInput> = {},
    options: NativeDefinitionOptions = {},
  ) {
    const definition = nativeAgentDefinition(
      config(overrides),
      INPUT,
      "Go.",
      options,
    );
    const input = {
      session: { id: "ses_parent", ...session },
      model: "test-model",
      ...opts,
    } as SpecializedAgentInput;
    const state = definition.createState?.(input);
    if (!state) throw new Error("A native definition always has state");
    return {
      definition,
      input,
      state,
      activeTools: definition.activeTools(input, state),
      stops: definition.stopWhen?.(input, state),
      extraTools: definition.extraTools?.(input, state),
    };
  }

  const output = z.object({ verdict: z.string() });

  const goalHost = (load: NativeGoalBinding["load"]): NativeGoalBinding => ({
    load,
    onTurnCandidate: vi.fn(async () => ({ action: "accept" as const })),
  });

  it("requires both the goals capability and an explicit trusted host", () => {
    const host = goalHost(vi.fn(async () => null));
    for (const built of [
      definitionOf({ goals: true }),
      definitionOf({}, {}, {}, { goalHost: host }),
    ]) {
      expect(built.activeTools).toEqual(["http_request"]);
      expect(built.extraTools).toBeUndefined();
      expect(built.definition.system?.(built.input, built.state)).toBe(
        "You test.",
      );
      expect(
        built.definition.onTurnCandidate?.(built.input, built.state),
      ).toBeUndefined();
    }
    expect(host.load).not.toHaveBeenCalled();
  });

  it("keeps the goal prompt and tools stable and reads the goal only when a claim executes", async () => {
    let current: Goal | null = null;
    const host = goalHost(vi.fn(async () => current));
    const built = definitionOf({ goals: true }, {}, {}, { goalHost: host });
    const update = built.extraTools?.update_goal;
    if (!update?.execute) throw new Error("Missing goal tool");
    const claim = {
      status: "blocked",
      summary: "Missing access",
      evidence: [],
    };
    const call = { toolCallId: "claim-1", messages: [] };
    const system = built.definition.system?.(built.input, built.state);
    expect(system).toBe(`You test.\n\n# Goals\n\n${GOAL_RULES}`);
    expect(built.activeTools).toEqual(["http_request", "update_goal"]);
    expect(host.load).not.toHaveBeenCalled();
    await expect(update.execute(claim, call)).resolves.toEqual({
      recorded: false,
      note: "No goal is active, so there is nothing to update.",
    });
    current = createGoal({
      sessionId: "ses_parent",
      objective: "Inspect access",
    });
    const firstId = current.id;
    const receipt = await update.execute(claim, call);
    expect(receipt).toMatchObject({ recorded: true, goalId: firstId });
    current = createGoal({
      sessionId: "ses_parent",
      objective: "Check a different target",
    });
    expect(receipt).toMatchObject({ goalId: firstId });
    await expect(update.execute(claim, call)).resolves.toMatchObject({
      recorded: true,
      goalId: current.id,
    });
    expect(built.definition.system?.(built.input, built.state)).toBe(system);
    expect(built.definition.activeTools(built.input, built.state)).toEqual(
      built.activeTools,
    );
    expect(host.load).toHaveBeenCalledWith("ses_parent");
    expect(host.onTurnCandidate).not.toHaveBeenCalled();
  });

  it.each([
    "complete",
    "blocked",
    "cancelled",
  ] as const)("refuses a claim for a %s goal", async (status) => {
    const host = goalHost(async () => ({
      ...createGoal({ sessionId: "ses_parent", objective: "Inspect access" }),
      status,
    }));
    const built = definitionOf({ goals: true }, {}, {}, { goalHost: host });
    const update = built.extraTools?.update_goal;
    if (!update?.execute) throw new Error("Missing goal tool");
    await expect(
      update.execute({}, { toolCallId: "claim", messages: [] }),
    ).resolves.toMatchObject({ recorded: false });
  });

  it("uses the actual child session and rejects a goal returned for its parent", async () => {
    const host = goalHost(
      vi.fn(async () =>
        createGoal({ sessionId: "ses_parent", objective: "Parent goal" }),
      ),
    );
    const built = definitionOf(
      { goals: true },
      {},
      { subagentId: "ses_child" },
      { goalHost: host },
    );
    const update = built.extraTools?.update_goal;
    if (!update?.execute) throw new Error("Missing goal tool");
    await expect(
      update.execute({}, { toolCallId: "claim", messages: [] }),
    ).rejects.toThrow("expected ses_child");
    expect(host.load).toHaveBeenCalledWith("ses_child");
  });

  it("honors a config's session identity override for a trusted child binding", async () => {
    const goal = createGoal({
      sessionId: "ses_override",
      objective: "Inspect access",
    });
    const host = goalHost(vi.fn(async () => goal));
    const built = definitionOf(
      { goals: true, hooks: { subagentId: () => "ses_override" } },
      {},
      { subagentId: "ses_child" },
      { goalHost: host },
    );
    const update = built.extraTools?.update_goal;
    if (!update?.execute) throw new Error("Missing goal tool");
    await expect(
      update.execute({}, { toolCallId: "claim", messages: [] }),
    ).resolves.toMatchObject({ recorded: true, goalId: goal.id });
    expect(host.load).toHaveBeenCalledWith("ses_override");
  });

  it("keeps configured stops and ending tools and hands the host the shared candidate callback", () => {
    const stop = () => false;
    const host = goalHost(async () => null);
    const built = definitionOf(
      {
        goals: true,
        runEndingTools: ["http_request"],
        hooks: { stopWhen: () => stop },
      },
      {},
      {},
      { goalHost: host },
    );
    expect(built.stops).toHaveLength(2);
    expect(built.stops).toContain(stop);
    expect(built.definition.runEndingTools?.(built.input, built.state)).toEqual(
      ["http_request", "update_goal"],
    );
    expect(built.definition.onTurnCandidate?.(built.input, built.state)).toBe(
      host.onTurnCandidate,
    );
    expect(built.state.run).not.toHaveProperty("goalHost");
  });

  it("extracts host authority before runtime options and never copies it to a spawned config", async () => {
    const host = goalHost(vi.fn(async () => null));
    const cfg = config({ goals: true, agents: ["worker"] });
    createAgentFromConfig(cfg, INPUT, {
      session: { id: "ses_parent" } as SessionInfo,
      model: "test-model",
      goalHost: host,
    });
    expect(agents[0]?.opts).not.toHaveProperty("goalHost");
    expect(build(agents[0]).activeTools).toContain("update_goal");
    await spawn(spawnerFor(cfg), {
      runtime: Object.assign(
        { toolProtocol: "direct" as const },
        { goalHost: host, onTurnCandidate: host.onTurnCandidate },
      ),
    });
    const child = build(agents[1]);
    expect(child.activeTools).not.toContain("update_goal");
    expect(agents[1]?.opts).not.toHaveProperty("goalHost");
    expect(agents[1]?.opts.onTurnCandidate).toBeUndefined();
    expect(host.load).not.toHaveBeenCalled();
  });

  it("reportError false keeps the response tool but drops report_error and its stop", () => {
    const withIt = definitionOf({ output });
    const without = definitionOf({ output, reportError: false });
    expect(withIt.activeTools).toEqual([
      "http_request",
      "response",
      "report_error",
    ]);
    expect(withIt.stops).toHaveLength(2);
    expect(without.activeTools).toEqual(["http_request", "response"]);
    expect(without.extraTools).toBeUndefined();
    expect(without.stops).toHaveLength(1);
    expect(
      without.definition.responseSchema?.(without.input, without.state),
    ).toBe(output);
  });

  it("omitting limits.steps adds no step cap, and no stop at all when nothing else stops the run", () => {
    expect(definitionOf({ limits: {} }).stops).toBeUndefined();
    expect(definitionOf({ limits: {}, output }).stops).toHaveLength(1);
    expect(
      definitionOf({ limits: {}, output, reportError: false }).stops,
    ).toBeUndefined();
  });

  it("hands the run-ending tools a config declares to the harness", () => {
    const built = definitionOf({ runEndingTools: ["http_request"] });
    expect(built.definition.runEndingTools?.(built.input, built.state)).toEqual(
      ["http_request"],
    );
  });

  it("adds the stop conditions a hook returns for this input", () => {
    const stopWhen = vi.fn((_input: unknown, _run: AgentRunContext) => [
      hasToolCall("done"),
      hasToolCall("finished"),
    ]);
    const built = definitionOf({ hooks: { stopWhen } });
    expect(built.stops).toHaveLength(3);
    expect(stopWhen).toHaveBeenCalledWith(INPUT, built.state.run);
    expect(
      definitionOf({
        limits: {},
        hooks: { stopWhen: () => hasToolCall("done") },
      }).stops,
    ).toHaveLength(1);
  });

  it("lets a step hook wrap the caller's callback and falls back to it without one", async () => {
    const calls: string[] = [];
    const next = vi.fn(async (_step: unknown) => {
      calls.push("caller");
    });
    const onStepFinish = vi.fn(
      (
        _input: unknown,
        _run: AgentRunContext,
        forward: StreamTextOnStepFinishCallback<ToolSet> | undefined,
      ) =>
        async (step: OnStepFinishEvent<ToolSet>) => {
          calls.push("hook");
          await forward?.(step);
        },
    );
    const hooked = definitionOf({ hooks: { onStepFinish } }, {}, {
      onStepFinish: next,
    } as never);
    const callback = hooked.definition.onStepFinish?.(
      hooked.input,
      hooked.state,
    );
    await callback?.({} as never);
    expect(calls).toEqual(["hook", "caller"]);
    expect(onStepFinish).toHaveBeenCalledWith(INPUT, hooked.state.run, next);

    const plain = definitionOf({});
    expect(
      plain.definition.onStepFinish?.(plain.input, plain.state),
    ).toBeUndefined();
  });

  it.each([
    undefined,
    "ses_worker",
  ])("passes only this run's prior tool results to setup (subagent %s)", (subagentId) => {
    const own = subagentId ?? "ses_parent";
    const seen: string[] = [];
    const saved = (
      toolCallId: string,
      sessionId?: string,
      subagentId?: string,
    ) => ({
      event: "tool-result" as const,
      payload: {
        toolCallId,
        toolName: "read_file",
        result: {},
        sessionId,
        subagentId,
      },
    });
    definitionOf(
      {
        hooks: {
          setup: (_input, run, results = []) => {
            seen.push(...results.map((result) => result.toolCallId));
            return run;
          },
        },
      },
      {},
      {
        subagentId,
        recordedEvents: [
          saved("untagged"),
          saved("own", own, subagentId),
          saved("descendant", undefined, "ses_child"),
          saved("foreign", "ses_other"),
          saved("conflict", own, "ses_child"),
          saved("other-session", "ses_other", own),
          {
            event: "tool-call-complete",
            payload: { toolCallId: "pending", toolName: "read_file", args: {} },
          },
        ],
      },
    );
    expect(seen).toEqual(["untagged", "own"]);
  });

  it("runs setup once after the host's extendRun and gives its result to the prompt and hooks", () => {
    interface HostRun extends AgentRunContext {
      workspaceId: string;
      folder?: string;
    }
    const order: string[] = [];
    const hosted = defineAgentConfig<
      Names,
      { target: string },
      unknown,
      HostRun
    >({
      ...config(),
      hooks: {
        setup: (input, run) => {
          order.push("setup");
          return {
            ...(run as HostRun),
            folder: `${(run as HostRun).workspaceId}/${input.target}`,
          };
        },
        cwd: (_input, run) => run?.folder,
      },
      input: z.object({ target: z.string() }),
      prompt: {
        system: "You test.",
        task: (_input, run) => `Folder: ${run?.folder}`,
      },
    });
    const definition = nativeAgentDefinition(hosted, INPUT, "Go.", {
      extendRun: (run) => {
        order.push("extendRun");
        return { ...run, workspaceId: "ws_1" } as HostRun;
      },
    });
    const opts = {
      session: { id: "ses_parent" },
      model: "test-model",
    } as SpecializedAgentInput;
    const state = definition.createState?.(opts);
    if (!state) throw new Error("A native definition always has state");
    expect(order).toEqual(["extendRun", "setup"]);
    expect(definition.prompt(opts, state)).toBe(
      "Folder: ws_1/https://app.example.test\n\nGo.",
    );
    expect(definition.agentCwd?.(opts, state)).toBe(
      "ws_1/https://app.example.test",
    );
    definition.prompt(opts, state);
    expect(order).toEqual(["extendRun", "setup"]);
  });

  it("puts the environment variable names and finding policy on the run context, never the values", () => {
    const { state } = definitionOf(
      {},
      {},
      {
        environmentVariables: { API_TOKEN: "s3cret", REGION: "eu" },
        findingPolicy: "external",
      },
    );
    expect(state.run.environmentVariableNames).toEqual(["API_TOKEN", "REGION"]);
    expect(state.run.findingPolicy).toBe("external");
    expect(JSON.stringify(state.run)).not.toContain("s3cret");

    const bare = definitionOf({}).state.run;
    expect(bare.environmentVariableNames).toBeUndefined();
    expect(bare.findingPolicy).toBeUndefined();
  });

  it("records the run's own tool calls with their success and status, not its children's, and stops at dispose", () => {
    const bus = new AgentEventBus();
    const { definition, state } = definitionOf(
      {},
      {},
      { eventBus: bus, subagentId: "ses_self" },
    );
    bus.emit("tool-result", {
      toolCallId: "call_upload",
      toolName: "http_request",
      result: { success: false, status: 400 },
      subagentId: "ses_self",
    });
    bus.emit("tool-result", {
      toolCallId: "call_shell",
      toolName: "execute_command",
      result: "ok",
      subagentId: "ses_self",
    });
    bus.emit("tool-result", {
      toolCallId: "call_child",
      toolName: "http_request",
      result: { success: true, status: 200 },
      subagentId: "ses_child",
    });
    expect(state.run.toolCalls()).toEqual([
      {
        toolCallId: "call_upload",
        toolName: "http_request",
        success: false,
        status: 400,
      },
      { toolCallId: "call_shell", toolName: "execute_command" },
    ]);
    definition.dispose?.(state);
    bus.emit("tool-result", {
      toolCallId: "call_late",
      toolName: "http_request",
      result: { success: true, status: 200 },
      subagentId: "ses_self",
    });
    expect(state.run.toolCalls()).toHaveLength(2);
    expect(definitionOf({}).state.run.toolCalls()).toEqual([]);
  });

  it("builds credentialsText from the caller's credential manager before the session's", () => {
    const manager = (text: string) => ({
      formatForPrompt: () => text,
      listReferences: () => [],
    });
    const both = definitionOf(
      {},
      { credentialManager: manager("session creds") as never },
      { credentialManager: manager("caller creds") as never },
    );
    expect(both.state.run.credentialsText).toBe("caller creds");
    expect(
      definitionOf({}, { credentialManager: manager("session creds") as never })
        .state.run.credentialsText,
    ).toBe("session creds");
    expect(
      definitionOf(
        {},
        { credentialManager: manager("session creds") as never },
        { credentialManager: manager("") as never },
      ).state.run.credentialsText,
    ).toBeUndefined();
    expect(definitionOf({}).state.run.credentialsText).toBeUndefined();
  });

  it("takes the run's credential references from the host before the credential manager's", () => {
    const hosted = [
      { id: "c1", type: "bearer-token" as const, role: "service" },
    ];
    const fromManager = [{ id: "c2", type: "username-password" as const }];
    const manager = {
      formatForPrompt: () => "",
      listReferences: () => fromManager,
    };
    expect(
      definitionOf(
        {},
        { credentialManager: manager as never },
        { credentialReferences: hosted },
      ).state.run.credentialReferences,
    ).toEqual(hosted);
    expect(
      definitionOf({}, { credentialManager: manager as never }).state.run
        .credentialReferences,
    ).toEqual(fromManager);
    expect(definitionOf({}).state.run.credentialReferences).toBeUndefined();
  });

  it("picks the response schema per run when output is a function", () => {
    const other = z.object({ score: z.number() });
    const pick = vi.fn((_input: unknown, run: AgentRunContext) =>
      run.findingPolicy === "external" ? other : undefined,
    );
    const structured = definitionOf(
      { output: pick },
      {},
      {
        findingPolicy: "external",
      },
    );
    expect(pick).toHaveBeenCalledWith(INPUT, structured.state.run);
    expect(
      structured.definition.responseSchema?.(
        structured.input,
        structured.state,
      ),
    ).toBe(other);
    expect(structured.activeTools).toEqual([
      "http_request",
      "response",
      "report_error",
    ]);
    expect(structured.stops).toHaveLength(2);

    const plain = definitionOf({ output: pick });
    expect(
      plain.definition.responseSchema?.(plain.input, plain.state),
    ).toBeUndefined();
    expect(plain.activeTools).toEqual(["http_request"]);
    expect(plain.extraTools).toBeUndefined();
    expect(plain.stops).toHaveLength(1);
  });

  it("narrows only the declared roster, then adds the response tool after it", () => {
    const activeTools = vi.fn((_input: unknown, tools: readonly string[]) =>
      tools.filter((name) => name !== "http_request"),
    );
    const built = definitionOf({
      tools: ["http_request", "grep"],
      output,
      reportError: false,
      hooks: { activeTools },
    });
    expect(activeTools).toHaveBeenCalledWith(
      INPUT,
      ["http_request", "grep"],
      built.state.run,
    );
    expect(built.activeTools).toEqual(["grep", "response"]);
  });

  it("folds a spawn's task into the input instead of appending it, and leaves a taskless run alone", () => {
    const withTask = vi.fn((input: { target: string }, task: string) => ({
      ...input,
      goal: task,
    }));
    const prompt = {
      system: "You test.",
      task: (input: unknown) => (input as { goal?: string }).goal ?? "no goal",
    };
    const opts = { session: { id: "ses_parent" }, model: "m" } as never;
    const build = (task: string) => {
      const definition = nativeAgentDefinition(
        config({ prompt, hooks: { withTask } }),
        INPUT,
        task,
      );
      return definition.prompt(opts, definition.createState?.(opts) as never);
    };
    expect(build("Map it")).toBe("Map it");
    expect(withTask).toHaveBeenCalledWith(INPUT, "Map it");
    withTask.mockClear();
    expect(build("")).toBe("no goal");
    expect(withTask).not.toHaveBeenCalled();
  });

  it("takes the subagent id and name from hooks and otherwise leaves the caller's", () => {
    const named = definitionOf({
      hooks: {
        subagentId: (_input, run) => run.subagentId ?? "judge",
        subagentName: () => "Judge",
      },
    });
    expect(named.definition.subagentId?.(named.input, named.state)).toBe(
      "judge",
    );
    expect(named.definition.subagentName?.(named.input, named.state)).toBe(
      "Judge",
    );
    const plain = definitionOf({});
    expect(
      plain.definition.subagentId?.(plain.input, plain.state),
    ).toBeUndefined();
    expect(
      plain.definition.subagentName?.(plain.input, plain.state),
    ).toBeUndefined();
  });
  it("lets a hook set the roster, in its order, with response and report_error added after", () => {
    const roster = vi.fn(
      (_input: unknown, tools: readonly string[], _run: AgentRunContext) => [
        "grep",
        ...tools,
      ],
    );
    const built = definitionOf({ output, hooks: { activeTools: roster } });
    expect(roster).toHaveBeenCalledWith(
      INPUT,
      ["http_request"],
      built.state.run,
    );
    expect(built.activeTools).toEqual([
      "grep",
      "http_request",
      "response",
      "report_error",
    ]);
    expect(
      definitionOf({
        output,
        hooks: { activeTools: () => ["response", "grep", "report_error"] },
      }).activeTools,
    ).toEqual(["response", "grep", "report_error"]);
  });

  it("validatesResponse false installs no response validator for the run", () => {
    const validateResponse = () => "no";
    const check = (validatesResponse?: () => boolean) => {
      const built = definitionOf({
        output,
        hooks: { validateResponse, validatesResponse },
      });
      return built.definition.validateResponse?.(built.input, built.state);
    };
    expect(check()).toBeTypeOf("function");
    expect(check(() => true)).toBeTypeOf("function");
    expect(check(() => false)).toBeUndefined();
  });

  it("refuses the response tool while the agent's own background children are live", () => {
    let live = 1;
    const liveChildren = vi.fn(() =>
      Array.from({ length: live }, (_, i) => ({ childId: `c${i}` })),
    );
    const built = definitionOf(
      { output, hooks: { validateResponse: () => "configured" } },
      {},
      { subagentSpawner: { liveChildren } as never, subagentId: "ses_lead" },
    );
    const validate = built.definition.validateResponse?.(
      built.input,
      built.state,
    );
    expect(validate?.({})).toContain("1 subagent you started is still running");
    expect(liveChildren).toHaveBeenCalledWith("ses_lead");
    live = 0;
    expect(validate?.({})).toBe("configured");
  });

  it("hands the subagent name to hooks on the run", () => {
    const built = definitionOf(
      {
        hooks: {
          subagentName: (_input, run) => run.subagentName ?? "Default",
        },
      },
      {},
      { subagentName: "Caller" },
    );
    expect(built.definition.subagentName?.(built.input, built.state)).toBe(
      "Caller",
    );
  });

  it("resolves a spawn by name onto the target its config reads from the input", () => {
    const resolved = resolveAgentSpawn(
      config({ hooks: { target: (input) => (input as typeof INPUT).target } }),
      { task: "Test it.", input: INPUT },
    );
    expect(resolved.target).toBe(INPUT.target);
  });

  it("forwards citesToolCalls from the config to the agent definition", () => {
    expect(
      definitionOf({ citesToolCalls: true }).definition.citesToolCalls,
    ).toBe(true);
    expect(definitionOf({}).definition.citesToolCalls).toBeUndefined();
  });
});
