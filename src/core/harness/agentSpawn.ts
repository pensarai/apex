import {
  type LanguageModelMiddleware,
  type StreamTextResult,
  stepCountIs,
  type ToolSet,
} from "ai";
import { z } from "zod";
import type { AgentEventBus, AgentEventMap } from "../eventBus";
import {
  type AgentLimits,
  type AnyAgentConfig,
  isLegacyAgentConfig,
  type Names,
  type NativeAgentConfig,
} from "../registry/agentConfig";
import type { Registry } from "../registry/registry";
import type { AgentDefinition } from "./defineAgent";
import type { AgentSubagentSpec, LegacySubagentSpec } from "./subagentSpawner";
import type { SpecializedAgentInput } from "./types";

/** A spawn by name the spawner cannot run: unknown agent, bad input, or a root-only agent. */
export class AgentSpawnError extends Error {
  override name = "AgentSpawnError";
}

/** @public Consumed by Console's durable subagent runtime. */
export interface AgentDeadline {
  timeMinutes: number;
  onDeadline: "wrap-up" | "stop";
}

/** @public Consumed by Console's durable subagent runtime. */
export interface ResolvedAgentSpawn {
  config: AnyAgentConfig;
  /** `spec.input` parsed by the config's `input` schema. */
  input: unknown;
  task: string;
  /** Today's typed spec, for a legacy agent; the spawner runs it unchanged. */
  legacySpec?: LegacySubagentSpec;
  connectors: "inherit" | "none";
  deadline?: AgentDeadline;
  /** The child's target, for the parent to check against its own scope. */
  target?: string;
}

/** @public Consumed by Console's durable subagent runtime. */
export function agentDeadline(
  limits: AgentLimits | undefined,
): AgentDeadline | undefined {
  if (limits?.timeMinutes === undefined) return undefined;
  return {
    timeMinutes: limits.timeMinutes,
    onDeadline: limits.onDeadline ?? "wrap-up",
  };
}

function parseInput(config: AnyAgentConfig, input: unknown): unknown {
  if (!config.input) {
    const empty =
      input === undefined ||
      (typeof input === "object" &&
        input !== null &&
        Object.keys(input).length === 0);
    if (!empty) {
      throw new AgentSpawnError(`Agent "${config.name}" takes no input`);
    }
    return undefined;
  }
  const parsed = config.input.safeParse(input ?? {});
  if (!parsed.success) {
    throw new AgentSpawnError(
      `Invalid input for agent "${config.name}":\n${z.prettifyError(parsed.error)}`,
    );
  }
  return parsed.data;
}

/**
 * Validates a spawn by name against one config and computes what the spawner
 * needs: parsed input, today's spec for a legacy agent, connectors and deadline.
 * @public Consumed by Console's durable subagent runtime.
 */
export function resolveAgentSpawn(
  config: AnyAgentConfig,
  spec: Pick<AgentSubagentSpec, "task" | "input">,
): ResolvedAgentSpawn {
  const input = parseInput(config, spec.input);
  const base = {
    config,
    input,
    task: spec.task,
    connectors: config.connectors ?? "none",
    deadline: agentDeadline(config.limits),
  } as const;
  if (isLegacyAgentConfig(config)) {
    if (!config.toSpec) {
      throw new AgentSpawnError(
        `Agent "${config.name}" runs only as a root agent and cannot be spawned by name`,
      );
    }
    const legacySpec = config.toSpec(spec.task, input);
    return {
      ...base,
      legacySpec,
      target: "target" in legacySpec ? legacySpec.target : undefined,
    };
  }
  return { ...base, target: config.hooks?.target?.(input) };
}

/** Resolves `spec.agent` in `agents`, then {@link resolveAgentSpawn}. @public */
export function resolveNamedAgent(
  agents: Registry<AnyAgentConfig>,
  spec: AgentSubagentSpec,
): ResolvedAgentSpawn {
  if (!agents.has(spec.agent)) {
    throw new AgentSpawnError(`Unknown agent "${spec.agent}"`);
  }
  return resolveAgentSpawn(agents.get(spec.agent), spec);
}

// ---------------------------------------------------------------------------
// Native configs
// ---------------------------------------------------------------------------

const PROMPT_FILE = /^\.{0,2}\/.*\.md$/;

type NativeConfig = NativeAgentConfig<Names, unknown, unknown>;

/** The definition a native config runs as in-process, for one spawn. */
export function nativeAgentDefinition(
  config: NativeConfig,
  input: unknown,
  task: string,
): AgentDefinition<SpecializedAgentInput, unknown> {
  const prompt =
    "build" in config.prompt
      ? config.prompt.build(input)
      : { system: config.prompt.system, task: config.prompt.task?.(input) };
  if (prompt.system && PROMPT_FILE.test(prompt.system)) {
    throw new AgentSpawnError(
      `Agent "${config.name}" names a prompt file (${prompt.system}); in-process spawns need the prompt text`,
    );
  }
  const userPrompt = [prompt.task, task].filter(Boolean).join("\n\n");
  const tools = [...config.tools];
  if (config.agents?.length && !tools.includes("spawn_agent")) {
    tools.push("spawn_agent");
  }
  const hooks = config.hooks;
  return {
    name: config.name,
    role: "worker",
    system: () => prompt.system,
    prompt: () => userPrompt,
    activeTools: () => tools,
    responseSchema: () => config.output,
    validateResponse: () =>
      hooks?.validateResponse
        ? (answer) => hooks.validateResponse?.(input, answer)
        : undefined,
    stopWhen: () => stepCountIs(config.limits.steps),
    resolveResult: hooks?.resolveResult
      ? (_opts, _state, stream, validated) =>
          hooks.resolveResult?.(
            input,
            validated,
            stream as StreamTextResult<ToolSet, never>,
          )
      : undefined,
    target: () => hooks?.target?.(input),
    browserEngine: () => hooks?.browserEngine?.(input),
    agentCwd: () => hooks?.cwd?.(input),
    fileWorkspaceRoot: () => hooks?.fileRoot?.(input),
  };
}

// ---------------------------------------------------------------------------
// Deadlines
// ---------------------------------------------------------------------------

/** @public Consumed by Console's durable subagent runtime. */
export const WRAP_UP_INSTRUCTION =
  "Your time budget for this task is used up. Do not start new work. Finish any step you are in the middle of, then give your final response now with what you have, and say what you did not get to.";

export interface DeadlineTimings {
  /** After the wrap-up instruction, how long the child may keep going. */
  wrapUpGraceMs: number;
  /** At the hard stop, how long to wait for in-flight tool calls to finish. */
  toolDrainMs: number;
}

export const DEFAULT_DEADLINE_TIMINGS: DeadlineTimings = {
  wrapUpGraceMs: 5 * 60_000,
  toolDrainMs: 10 * 60_000,
};

/** What the parent gets when a child is stopped for time. @public */
export interface ChildDeadlineResult {
  status: "stopped-for-time";
  agent: string;
  timeMinutes: number;
  onDeadline: "wrap-up" | "stop";
  /** Text the child produced before it stopped. */
  output?: string;
  /** Its last `checkpoint_state` snapshot. */
  checkpoint?: unknown;
  /** The child's own result, when it returned one after the stop. */
  result?: unknown;
  message: string;
}

/** @public Consumed by Console's durable subagent runtime. */
export function isChildDeadlineResult(
  value: unknown,
): value is ChildDeadlineResult {
  return (
    typeof value === "object" &&
    value !== null &&
    (value as { status?: unknown }).status === "stopped-for-time"
  );
}

function minutes(ms: number): string {
  const value = Math.round((ms / 60_000) * 10) / 10;
  return `${value} minute${value === 1 ? "" : "s"}`;
}

/** Builds the result and its message, so every host words a stop the same way. @public */
export function childDeadlineResult(args: {
  agent: string;
  deadline: AgentDeadline;
  graceMs: number;
  cancelledToolCalls: number;
  output?: string;
  checkpoint?: unknown;
  result?: unknown;
}): ChildDeadlineResult {
  const { agent, deadline, cancelledToolCalls } = args;
  const output = args.output?.trim() ? args.output : undefined;
  const how =
    deadline.onDeadline === "wrap-up"
      ? `It was told to wrap up and stopped ${minutes(args.graceMs)} later.`
      : "It was stopped immediately.";
  const tools =
    cancelledToolCalls > 0
      ? ` ${cancelledToolCalls} in-flight tool call${cancelledToolCalls === 1 ? " was" : "s were"} cancelled.`
      : deadline.onDeadline === "wrap-up"
        ? " Its tool calls were allowed to finish."
        : "";
  const saved = [
    args.result !== undefined ? "its result" : undefined,
    output ? `its partial output (${output.length} characters)` : undefined,
    args.checkpoint !== undefined ? "its last checkpoint" : undefined,
  ].filter(Boolean);
  const kept = saved.length
    ? ` Returned: ${saved.join(", ")}.`
    : " It produced no output or checkpoint to return.";
  return {
    status: "stopped-for-time",
    agent,
    timeMinutes: deadline.timeMinutes,
    onDeadline: deadline.onDeadline,
    ...(output ? { output } : {}),
    ...(args.checkpoint !== undefined ? { checkpoint: args.checkpoint } : {}),
    ...(args.result !== undefined ? { result: args.result } : {}),
    message: `${agent} stopped at its time budget of ${minutes(deadline.timeMinutes * 60_000)}. ${how}${tools}${kept}`,
  };
}

function isErrorResult(result: unknown): boolean {
  const type = (result as { type?: unknown } | null)?.type;
  return type === "error-text" || type === "error-json";
}

/**
 * Enforces one child's time budget in-process. `wrap-up` injects
 * {@link WRAP_UP_INSTRUCTION} into the child's model calls, then aborts after
 * the grace period once in-flight tool calls settle; `stop` aborts at once.
 */
export class DeadlineWatch {
  private readonly controller = new AbortController();
  private readonly inFlight = new Set<string>();
  private readonly timers: ReturnType<typeof setTimeout>[] = [];
  private readonly detach: (() => void)[] = [];
  private toolsSettled?: () => void;
  private wrappingUp = false;
  private disposed = false;
  private output = "";
  private checkpoint: unknown;
  private readonly proposedCheckpoints = new Map<string, unknown>();
  private cancelledToolCalls = 0;
  /** True once the child was aborted for time. */
  stopped = false;

  constructor(
    private readonly agent: string,
    private readonly deadline: AgentDeadline,
    private readonly timings: DeadlineTimings,
    bus: AgentEventBus,
    childId: string,
  ) {
    const own = (event: { subagentId?: string }) =>
      !event.subagentId || event.subagentId === childId;
    const listen = <K extends keyof AgentEventMap>(
      event: K,
      handler: (payload: AgentEventMap[K]) => void,
    ) => {
      bus.on(event, handler);
      this.detach.push(() => bus.off(event, handler));
    };
    listen("text-delta", (event) => {
      if (own(event)) this.output += event.text;
    });
    listen("tool-call-complete", (event) => {
      if (!own(event)) return;
      this.inFlight.add(event.toolCallId);
      if (event.toolName === "checkpoint_state") {
        this.proposedCheckpoints.set(event.toolCallId, event.args);
      }
    });
    listen("tool-result", (event) => {
      if (!own(event)) return;
      if (this.proposedCheckpoints.has(event.toolCallId)) {
        const proposed = this.proposedCheckpoints.get(event.toolCallId);
        this.proposedCheckpoints.delete(event.toolCallId);
        if (!isErrorResult(event.result)) this.checkpoint = proposed;
      }
      this.settle(event.toolCallId);
    });
    listen("tool-output-denied", (event) => {
      if (own(event)) this.settle(event.toolCallId);
    });
    // A step only finishes after its tool calls, including ones that errored.
    listen("step-finish", (event) => {
      if (own(event)) this.settle();
    });
  }

  get signal(): AbortSignal {
    return this.controller.signal;
  }

  /** Appends the wrap-up instruction to the child's agent-loop calls once its time is up. */
  readonly middleware: LanguageModelMiddleware = {
    specificationVersion: "v3",
    transformParams: async ({ params }) => {
      if (!this.wrappingUp || !params.tools?.length) return params;
      return {
        ...params,
        prompt: [
          ...params.prompt,
          {
            role: "user",
            content: [{ type: "text", text: WRAP_UP_INSTRUCTION }],
          },
        ],
      };
    },
  };

  start(): void {
    this.after(this.deadline.timeMinutes * 60_000, () => {
      if (this.deadline.onDeadline === "stop") {
        this.abort();
        return;
      }
      this.wrappingUp = true;
      this.after(this.timings.wrapUpGraceMs, () => {
        void this.stopAfterTools();
      });
    });
  }

  result(childResult?: unknown): ChildDeadlineResult {
    return childDeadlineResult({
      agent: this.agent,
      deadline: this.deadline,
      graceMs: this.timings.wrapUpGraceMs,
      cancelledToolCalls: this.cancelledToolCalls,
      output: this.output,
      checkpoint: this.checkpoint,
      result: childResult,
    });
  }

  dispose(): void {
    this.disposed = true;
    for (const timer of this.timers) clearTimeout(timer);
    for (const off of this.detach) off();
    this.toolsSettled?.();
  }

  private after(ms: number, run: () => void): void {
    const timer = setTimeout(run, ms);
    timer.unref?.();
    this.timers.push(timer);
  }

  private settle(toolCallId?: string): void {
    if (toolCallId) this.inFlight.delete(toolCallId);
    else this.inFlight.clear();
    if (this.inFlight.size === 0) this.toolsSettled?.();
  }

  private async stopAfterTools(): Promise<void> {
    if (this.inFlight.size > 0) {
      await new Promise<void>((resolve) => {
        this.toolsSettled = resolve;
        this.after(this.timings.toolDrainMs, resolve);
      });
    }
    this.abort();
  }

  private abort(): void {
    if (this.stopped || this.disposed) return;
    this.cancelledToolCalls = this.inFlight.size;
    this.stopped = true;
    this.controller.abort(new Error(`${this.agent} reached its time budget`));
  }
}
