import {
  hasToolCall,
  type LanguageModelMiddleware,
  type StopCondition,
  type StreamTextResult,
  stepCountIs,
  type ToolSet,
} from "ai";
import { z } from "zod";
import type { AgentEventBus, AgentEventMap } from "../eventBus";
import {
  createUpdateGoalTool,
  GOAL_RULES,
  type NativeGoalBinding,
  UPDATE_GOAL_TOOL_NAME,
} from "../goals";
import type {
  AgentLimits,
  AgentRunContext,
  AgentRunTools,
  AnyAgentConfig,
  Names,
  NativeAgentConfig,
} from "../registry/agentConfig";
import type { Registry } from "../registry/registry";
import { callbackDomains } from "../tools/backends/callbacks";
import {
  createReportErrorTool,
  PentestReportedError,
  REPORT_ERROR_TOOL_NAME,
  type ReportedError,
} from "../tools/reportError";
import { RESPONSE_TOOL_NAME } from "../tools/response";
import type { AgentDefinition } from "./defineAgent";
import {
  type DocumentedFindings,
  recordedFindingTitles,
  type SpawnedAgents,
  trackDocumentedFindings,
  trackSpawnedAgents,
} from "./findingAttribution";
import type { AgentSubagentSpec, SubagentSpawner } from "./subagentSpawner";
import { type ToolCallLog, trackToolCalls } from "./toolCallLog";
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
 * needs: parsed input, connectors, deadline and target.
 * @public Consumed by Console's durable subagent runtime.
 */
export function resolveAgentSpawn(
  config: AnyAgentConfig,
  spec: Pick<AgentSubagentSpec, "task" | "input">,
): ResolvedAgentSpawn {
  const input = parseInput(config, spec.input);
  return {
    config,
    input,
    task: spec.task,
    connectors: config.connectors ?? "none",
    deadline: agentDeadline(config.limits),
    target: config.hooks?.target?.(input),
  };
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

/** What one native run shares between its builders. */
interface NativeRunState {
  run: AgentRunContext;
  output?: z.ZodType;
  prompt: { system?: string; task: string };
  extra?: AgentRunTools;
  reportedError: ReportedError | null;
  findings?: DocumentedFindings;
  children?: SpawnedAgents;
  calls?: ToolCallLog;
}

/** @public Consumed by Console's durable subagent runtime. */
export interface NativeDefinitionOptions {
  /** Explicit authority for this run only; never copied by model-spawned children. */
  goalHost?: NativeGoalBinding;
  /** Adds the host's own fields to the run context. */
  extendRun?(
    run: AgentRunContext,
    opts: SpecializedAgentInput,
  ): AgentRunContext;
  /** Whose live children refuse the response tool when the run has no `subagentSpawner` of its own. */
  spawner?: Pick<SubagentSpawner, "liveChildren">;
}

function agentRunContext(
  opts: SpecializedAgentInput,
  target: string | undefined,
  findings: DocumentedFindings | undefined,
  children: SpawnedAgents | undefined,
  calls: ToolCallLog | undefined,
): AgentRunContext {
  const config = opts.session.config;
  return {
    session: opts.session,
    subagentId: opts.subagentId,
    subagentName: opts.subagentName,
    backends: opts.backends,
    attackSurfaceArtifactsPath: opts.attackSurfaceArtifactsPath,
    sandbox: opts.sandbox,
    // Read from the operator's session config, never from the spawn input.
    policy: {
      allowDestructiveActions: config?.allowDestructiveActions === true,
      allowRateLimitTesting: config?.allowRateLimitTesting === true,
    },
    credentialsText:
      (
        opts.credentialManager ?? opts.session.credentialManager
      )?.formatForPrompt() || undefined,
    credentialReferences:
      opts.credentialReferences ??
      (
        opts.credentialManager ?? opts.session.credentialManager
      )?.listReferences(),
    extraToolNames: Object.keys(opts.extraTools ?? {}),
    environmentVariableNames: opts.environmentVariables
      ? Object.keys(opts.environmentVariables)
      : undefined,
    findingPolicy: opts.findingPolicy,
    knownFindings: opts.findingsRegistry?.getFindings() ?? [],
    callbackDomains: callbackDomains({ ...opts, target }),
    grpc: opts.grpc,
    systemScope: opts.systemScope,
    findingsRegistry: opts.findingsRegistry,
    browserSession: opts.browserSession,
    documentedFindingIds: () => findings?.ids ?? [],
    documentedFindingTitles: new Set(
      recordedFindingTitles(opts.recordedEvents ?? [], opts.subagentId),
    ),
    spawnedAgents: () => children?.list() ?? [],
    toolCalls: () => calls?.list() ?? [],
  };
}

function assertPromptText(config: NativeConfig, system: string | undefined) {
  if (system && PROMPT_FILE.test(system)) {
    throw new AgentSpawnError(
      `Agent "${config.name}" names a prompt file (${system}); in-process spawns need the prompt text`,
    );
  }
}

function stopConditions(
  ...conditions: (
    | StopCondition<ToolSet>
    | StopCondition<ToolSet>[]
    | undefined
  )[]
): StopCondition<ToolSet>[] {
  return conditions.flat().filter((c) => c !== undefined);
}

/**
 * The definition a native config runs as, for one spawn. A config with
 * `output` gets the `response` tool for it and, unless `reportError` is
 * false, `report_error` to end the run as a failure. Hooks and `prompt.task` receive the run context.
 * @public Consumed by Console's durable subagent runtime.
 */
export function nativeAgentDefinition(
  config: NativeConfig,
  spawnInput: unknown,
  spawnTask: string,
  options: NativeDefinitionOptions = {},
): AgentDefinition<SpecializedAgentInput, unknown, NativeRunState> {
  if (!("build" in config.prompt))
    assertPromptText(config, config.prompt.system);
  const hooks = config.hooks;
  const goalHost = config.goals === true ? options.goalHost : undefined;
  const folded = spawnTask !== "" && hooks?.withTask !== undefined;
  const input = folded ? hooks?.withTask?.(spawnInput, spawnTask) : spawnInput;
  const task = folded ? "" : spawnTask;
  const reportsError = (state: NativeRunState) =>
    state.output !== undefined && config.reportError !== false;
  return {
    name: config.name,
    role: "worker",
    recoverIncompleteResponse: config.recoverIncompleteResponse,
    citesToolCalls: config.citesToolCalls,
    createState: (opts) => {
      // A continued run replays its earlier events, which a compaction of its messages does not touch.
      const recorded = opts.recordedEvents;
      const findings = opts.eventBus
        ? trackDocumentedFindings(opts.eventBus, opts.subagentId, recorded)
        : undefined;
      const children =
        opts.eventBus && config.agents?.length
          ? trackSpawnedAgents(opts.eventBus, opts.subagentId, recorded)
          : undefined;
      const calls = opts.eventBus
        ? trackToolCalls(opts.eventBus, opts.subagentId, recorded)
        : undefined;
      try {
        const base = agentRunContext(
          opts,
          hooks?.target?.(input) ?? opts.target,
          findings,
          children,
          calls,
        );
        const extended = options.extendRun?.(base, opts) ?? base;
        const owner = opts.subagentId ?? opts.session.id;
        const run =
          hooks?.setup?.(
            input,
            extended,
            // A restored session tree leaves its own events untagged and tags descendants.
            recorded?.flatMap(({ event, payload }) =>
              event === "tool-result" &&
              (payload.subagentId === undefined ||
                payload.subagentId === owner) &&
              (payload.sessionId === undefined || payload.sessionId === owner)
                ? [payload]
                : [],
            ),
          ) ?? extended;
        const output =
          typeof config.output === "function"
            ? config.output(input, run)
            : config.output;
        const prompt =
          "build" in config.prompt
            ? config.prompt.build(input, run)
            : {
                system: config.prompt.system,
                task: config.prompt.task?.(input, run),
              };
        assertPromptText(config, prompt.system);
        // Like a coding agent's skill list: the model can only load a skill it knows exists.
        const skillCatalog = (config.tools as readonly string[]).includes(
          "read_skill",
        )
          ? opts.skillsRegistry?.buildCatalog()
          : undefined;
        return {
          run,
          output,
          prompt: {
            system: [
              prompt.system,
              skillCatalog,
              goalHost ? `# Goals\n\n${GOAL_RULES}` : undefined,
            ]
              .filter(Boolean)
              .join("\n\n"),
            task: [prompt.task, task].filter(Boolean).join("\n\n"),
          },
          extra: hooks?.extraTools?.(input, run),
          reportedError: null,
          findings,
          children,
          calls,
        };
      } catch (error) {
        findings?.dispose();
        children?.dispose();
        calls?.dispose();
        throw error;
      }
    },
    system: (_opts, state) => state.prompt.system,
    prompt: (_opts, state) => state.prompt.task,
    activeTools: (_opts, state) => {
      const declared = new Set<string>(config.tools);
      if (config.agents?.length) declared.add("spawn_agent");
      const tools = new Set<string>(
        hooks?.activeTools?.(input, [...declared], state.run) ?? declared,
      );
      if (state.output) tools.add(RESPONSE_TOOL_NAME);
      if (reportsError(state)) tools.add(REPORT_ERROR_TOOL_NAME);
      if (goalHost) tools.add(UPDATE_GOAL_TOOL_NAME);
      for (const name of Object.keys(state.extra?.tools ?? {})) tools.add(name);
      return [...tools];
    },
    responseSchema: (_opts, state) => state.output,
    runEndingTools: () =>
      goalHost
        ? [...(config.runEndingTools ?? []), UPDATE_GOAL_TOOL_NAME]
        : config.runEndingTools,
    onTurnCandidate: () => goalHost?.onTurnCandidate,
    extraTools: (opts, state) => {
      const tools: ToolSet = { ...state.extra?.tools };
      if (goalHost)
        tools[UPDATE_GOAL_TOOL_NAME] = createUpdateGoalTool({
          sessionId:
            hooks?.subagentId?.(input, state.run) ??
            opts.subagentId ??
            opts.session.id,
          load: (sessionId) => goalHost.load(sessionId),
        });
      if (reportsError(state)) {
        tools[REPORT_ERROR_TOOL_NAME] = createReportErrorTool((error) => {
          state.reportedError = error;
        }, opts.findingPolicy);
      }
      return Object.keys(tools).length > 0 ? tools : undefined;
    },
    validateResponse: (opts, state) => {
      const configured =
        hooks?.validateResponse &&
        hooks.validatesResponse?.(input, state.run) !== false
          ? (answer: unknown) =>
              hooks.validateResponse?.(input, answer, state.run)
          : undefined;
      const spawner = opts.subagentSpawner ?? options.spawner;
      if (!state.output || !spawner) return configured;
      return (answer) => {
        const live =
          spawner
            .liveChildren?.(opts.subagentId ?? opts.session.id)
            .filter((c) => !c.blocking).length ?? 0;
        if (live > 0) {
          return `${live} subagent${live === 1 ? "" : "s"} you started ${live === 1 ? "is" : "are"} still running; wait for ${live === 1 ? "its" : "their"} completion message${live === 1 ? "" : "s"} before giving your response.`;
        }
        return configured?.(answer);
      };
    },
    stopWhen: (_opts, state) => {
      const stops = stopConditions(
        config.limits.steps === undefined
          ? undefined
          : stepCountIs(config.limits.steps),
        reportsError(state) ? hasToolCall(REPORT_ERROR_TOOL_NAME) : undefined,
        state.extra?.stopWhen,
        hooks?.stopWhen?.(input, state.run),
      );
      return stops.length > 0 ? stops : undefined;
    },
    onStepFinish: (opts, state) =>
      hooks?.onStepFinish?.(input, state.run, opts.onStepFinish),
    resolveResult: async (_opts, state, stream, validated) => {
      if (state.reportedError) {
        throw new PentestReportedError(state.reportedError);
      }
      return hooks?.resolveResult
        ? await hooks.resolveResult(
            input,
            validated,
            stream as StreamTextResult<ToolSet, never>,
            state.run,
          )
        : validated;
    },
    documentedFindingTitles: (_opts, state) =>
      state.run.documentedFindingTitles,
    dispose: (state) => {
      state.findings?.dispose();
      state.children?.dispose();
      state.calls?.dispose();
    },
    target: (_opts, state) => hooks?.target?.(input, state.run),
    browserEngine: (_opts, state) => hooks?.browserEngine?.(input, state.run),
    agentCwd: (_opts, state) => hooks?.cwd?.(input, state.run),
    fileWorkspaceRoot: (_opts, state) => hooks?.fileRoot?.(input, state.run),
    subagentId: (_opts, state) => hooks?.subagentId?.(input, state.run),
    subagentName: (_opts, state) => hooks?.subagentName?.(input, state.run),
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
