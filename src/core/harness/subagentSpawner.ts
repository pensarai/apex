import type {
  LanguageModelMiddleware,
  ModelMessage,
  StopCondition,
  StreamTextOnStepFinishCallback,
  ToolSet,
} from "ai";
import type { z } from "zod";
import type { AuthenticationAgentInput } from "../agents/authentication-agent/task";
import type { PentestResult } from "../agents/pentest/core";
import type {
  AIAuthConfig,
  AIModel,
  CacheMetrics,
  OpenAIReasoningEffort,
  ReasoningSetting,
  ThinkingEffort,
  UsageRecorder,
} from "../ai";
import { getModelSettings, runWithNativeRolloutSession } from "../ai";
import type { GrpcPentestContext } from "../attack-surface/grpcSchema";
import {
  type ActorHandoffBinding,
  ActorHandoffCoordinator,
  guardActorHandoff,
} from "../checks";
import {
  type ConnectorToolProvider,
  type ConnectorToolSelection,
  selectConnectorTools,
} from "../connectors";
import type { CredentialManager, CredentialReference } from "../credentials";
import { AgentEventBus } from "../eventBus";
import type { AttackSurfaceRegistry } from "../findings/attackSurfaceRegistry";
import type { FindingJudgeInput } from "../findings/judge";
import type { FindingsRegistry } from "../findings/registry";
import { createLogger } from "../logger/structured";
import type { AnyAgentConfig } from "../registry/agentConfig";
import type { Registry } from "../registry/registry";
import type { SessionInfo } from "../session";
import {
  loadSubagentEvents,
  loadSubagentMessages,
  loadSubagentSystemPrompt,
  saveSubagentSystemPrompt,
} from "../session/persistence";
import type { SkillsRegistry } from "../skills/registry";
import type { PlaywrightMcpSession, UnifiedSandbox } from "../tools";
import type { CallbackBackend, ToolBackends } from "../tools/backends/types";
import { sandboxActorHandoffCoordinator } from "../tools/sandboxPlaywright";
import { scopedLogger } from "../util/lazyLogger";
import { runWithBoundedConcurrency } from "../utils/concurrency";
import {
  type BrowserSessionProvider,
  inProcessSeams,
  randomSessionIdFactory,
  resolveItemHooks,
  type SessionIdFactory,
  type WorkflowSeams,
} from "../workflows/seams";
import {
  AgentSpawnError,
  type ChildDeadlineResult,
  DEFAULT_DEADLINE_TIMINGS,
  type DeadlineTimings,
  DeadlineWatch,
  isChildDeadlineResult,
  type ResolvedAgentSpawn,
  resolveNamedAgent,
} from "./agentSpawn";
import type { InboundMessage, SubagentOutcome } from "./inbox";
import { inheritRuntime } from "./inheritRuntime";
import { type InProcessInbox, inboxFor } from "./inProcessInbox";
import { closeDanglingToolCalls } from "./interruptedStepMessages";
import type { OffensiveSecurityAgent } from "./offensiveSecurityAgent";
import type { RecordedEvent } from "./recordedEvents";
import type { SubagentDepth } from "./subagentDepth";
import type {
  AgentHooks,
  FindingPolicy,
  StreamIdFactory,
  SystemPentestScope,
} from "./types";

const log = scopedLogger(() => createLogger("subagent-spawner"));

export type WorkerBrowser = PlaywrightMcpSession | UnifiedSandbox | undefined;

const inheritedBrowserGuards = new WeakMap<
  PlaywrightMcpSession,
  ActorHandoffCoordinator
>();
const separateBrowserGuard = new ActorHandoffCoordinator({
  hostId: "apex-local-mcp-separate",
});

function inheritedBrowserGuard(session: PlaywrightMcpSession) {
  let guard = inheritedBrowserGuards.get(session);
  if (!guard) {
    guard = new ActorHandoffCoordinator({ hostId: "apex-local-mcp-inherited" });
    inheritedBrowserGuards.set(session, guard);
  }
  return guard;
}

/** Registry key selecting which child agent {@link SubagentSpawner.spawn} builds. */
export type SubagentType =
  | "pentest"
  | "code"
  | "recon-worker"
  | "whitebox-attack-surface"
  | "blackbox-attack-surface"
  | "authentication"
  | "finding-judge";

export {
  type AgentDeadline,
  AgentSpawnError,
  agentDeadline,
  type ChildDeadlineResult,
  childDeadlineResult,
  isChildDeadlineResult,
  type NativeDefinitionOptions,
  nativeAgentDefinition,
  type ResolvedAgentSpawn,
  resolveAgentSpawn,
  resolveNamedAgent,
  WRAP_UP_INSTRUCTION,
} from "./agentSpawn";
export {
  type DocumentedFindings,
  documentedFindingId,
  type SpawnedAgentResult,
  type SpawnedAgents,
  trackDocumentedFindings,
  trackSpawnedAgents,
} from "./findingAttribution";

/**
 * A child spawned by name from an agent registry. The spawner validates
 * `input` against the config's `input` schema and reads limits and connectors
 * from the config.
 */
export type AgentSubagentSpec = {
  type: "agent";
  agent: string;
  task: string;
  input?: unknown;
};

/**
 * What a spawn builds: a registry agent by name, or one of the typed shapes.
 * Nothing in Apex emits a typed shape; they are accepted only so journaled
 * durable children replay. Delete the typed shapes 14 days after this ships.
 */
export type SubagentSpec = AgentSubagentSpec | LegacySubagentSpec;

/** Replay only: delete 14 days after by-name spawns ship. Type-specific construction fields; the `type` also selects the runner. */
export type LegacySubagentSpec =
  | {
      type: "pentest";
      target: string;
      objectives: string[];
      context?: string;
      grpc?: GrpcPentestContext;
      systemScope?: SystemPentestScope;
      role?: "worker";
      findingsRegistry?: FindingsRegistry;
      browserSession?: PlaywrightMcpSession;
    }
  | {
      type: "code";
      codebasePath: string;
      objective: string;
      system?: string;
      responseSchema?: z.ZodSchema;
      stopWhen?: StopCondition<ToolSet>;
      excludeTools?: string[];
      projectThreatModel?: string;
      attackSurfaceRegistry?: AttackSurfaceRegistry;
    }
  | {
      type: "recon-worker";
      goal: string;
      target?: string;
      codebasePath?: string;
      excludeTools?: string[];
      attackSurfaceRegistry?: AttackSurfaceRegistry;
    }
  | {
      type: "whitebox-attack-surface";
      codebasePath: string;
      attackSurfaceRegistry?: AttackSurfaceRegistry;
    }
  | {
      type: "blackbox-attack-surface";
      target: string;
      attackSurfaceRegistry?: AttackSurfaceRegistry;
    }
  | {
      type: "authentication";
      target: string;
      authHints?: AuthenticationAgentInput["authHints"];
    }
  | {
      type: "finding-judge";
      judgeInput: FindingJudgeInput;
      target?: string;
    };

const CONNECTOR_TOOLS_BY_TYPE: {
  [T in SubagentType]: ConnectorToolSelection;
} = {
  pentest: "inherit",
  "recon-worker": "inherit",
  "whitebox-attack-surface": "inherit",
  "blackbox-attack-surface": "inherit",
  code: "none",
  authentication: "none",
  "finding-judge": "none",
};

/**
 * The connector tools a child of `type` gets when its spawn doesn't choose.
 * Roles that don't need external systems get none, so injected text in what
 * they read can't reach a connector.
 * @public Consumed by Console's durable subagent runtime.
 */
export function defaultConnectorToolSelection(
  type: SubagentType,
): ConnectorToolSelection {
  return CONNECTOR_TOOLS_BY_TYPE[type];
}

/**
 * Harness the parent runtime injects into every child. The durable hooks and
 * `sandbox` are inherited from the parent so a spawned child is subject to the
 * same middleware / usage recording / id minting / execution sandbox.
 * @public Consumed by Console's durable subagent runtime.
 */
export interface SpawnRuntime {
  findingPolicy?: FindingPolicy;
  session: SessionInfo;
  model: AIModel;
  toolProtocol?: AgentHooks["toolProtocol"];
  authConfig?: AIAuthConfig;
  abortSignal?: AbortSignal;
  sandbox?: UnifiedSandbox;
  backends?: ToolBackends;
  /** The run's callback domain reader, inherited so workers can read callbacks. */
  callbacks?: CallbackBackend;
  credentialManager?: CredentialManager;
  credentialReferences?: CredentialReference[];
  display?: string;
  enableThinking?: boolean;
  thinkingEffort?: ThinkingEffort | null;
  openAIReasoningEffort?: OpenAIReasoningEffort | null;
  reasoning?: ReasoningSetting;
  environmentVariables?: Record<string, string>;
  secretValues?: string[];
  languageModelMiddleware?: LanguageModelMiddleware | LanguageModelMiddleware[];
  usageRecorder?: UsageRecorder;
  toolExecutionContext?: AgentHooks["toolExecutionContext"];
  streamIdFactory?: StreamIdFactory;
  /** The parent's connector tools; each spawn narrows them with {@link SpawnOptions.connectorTools}. */
  connectorTools?: ConnectorToolProvider;
  /** The host's skills, readable with `read_skill` by a child that offers it. */
  skillsRegistry?: SkillsRegistry;
  /** Passed to a child spawned by name; typed specs carry their own. */
  findingsRegistry?: FindingsRegistry;
  /** Passed to a child spawned by name. */
  attackSurfaceRegistry?: AttackSurfaceRegistry;
  /** Passed to a child spawned by name: the project-level threat model it works under. */
  projectThreatModel?: string;
  /** The parent's browser, shared with a child spawned by name; the child does not own it. */
  browserSession?: PlaywrightMcpSession;
  grpc?: GrpcPentestContext;
  systemScope?: SystemPentestScope;
  /** The depth a child spawned by name starts at. */
  subagentDepth?: SubagentDepth;
  /**
   * Step-usage + cache-metric callbacks forwarded to spawned workers. The inline
   * spawner path uses these for usage accounting; the durable runtime attributes
   * usage via {@link usageRecorder} instead and leaves them unset.
   */
  onStepFinish?: StreamTextOnStepFinishCallback<ToolSet>;
  onCacheMetrics?: (metrics: CacheMetrics) => void;
}

/** @public Consumed by Console's durable subagent runtime. */
export interface SpawnOptions<TResult = unknown> {
  /** What to build: a registry agent by name, or a typed shape. */
  spec: SubagentSpec;

  /** Harness inherited from the parent runtime. */
  runtime: SpawnRuntime;

  actorHandoff?: ActorHandoffBinding<WorkerBrowser>;

  /**
   * Which of the parent's connector tools the child gets. Unset → the config's
   * `connectors` for a named agent, else the type's
   * {@link defaultConnectorToolSelection}. A durable spawner that rebuilds the
   * provider applies the same resolution to the rebuilt one.
   */
  connectorTools?: ConnectorToolSelection;

  /** Parent bus the child's events bubble to via {@link AgentEventBus.attachChild}. */
  parentBus?: AgentEventBus;

  /** Explicit child id. When omitted, minted via the spawner's id factory. */
  subagentId?: string;

  /** UI label — `subagent-spawn.name` and the child's `subagentName`. */
  subagentName?: string;

  /** Payload for the `subagent-spawn` `input` field. */
  lifecycleInput?: unknown;

  /** Owning agent id → lifecycle `parentSubagentId`. */
  parentSubagentId?: string;

  /** Owning agent session id → lifecycle `parentSessionId`. */
  parentSessionId?: string;

  /** AI SDK tool call that authoritatively launched this child. */
  parentToolCallId?: string;

  /** Stamp the child's own id as `sessionId` on lifecycle events. */
  stampChildSessionId?: boolean;

  /** When set, await the child's background drain (bounded) before `subagent-complete`. */
  drainGraceMs?: number;

  /** Derive the completion status from the result (default: resolve → completed). */
  resolveStatus?: (result: TResult) => "completed" | "failed";

  /** Called with the freshly minted (or overridden) child id. */
  onSpawned?: (childId: string) => void;

  /** Attach listeners to the child bus before consumption (e.g. text capture). */
  beforeConsume?: (childBus: AgentEventBus) => void;

  /** Runs after a successful consume, before the drain wait and completion emit. */
  onConsumed?: (result: TResult) => void | Promise<void>;

  /** Runs after a failed consume, before the drain wait and completion emit. */
  onError?: (error: unknown) => void | Promise<void>;
}

/** A started child: addressable at once, its result settling later. */
export interface SpawnHandle<TResult = unknown> {
  /** The child's session id. */
  childId: string;
  /** Settles as {@link SubagentSpawner.spawn} would. */
  result: Promise<TResult>;
}

/** How many background children a parent may run at once, unless its run sets `subagentConcurrency`. */
export const DEFAULT_SUBAGENT_CONCURRENCY = 4;

/** How long a stop waits for the child to unwind before reporting it as still stopping. */
export const STOP_CONFIRM_TIMEOUT_MS = 20_000;

/** How long a continuation waits for the previous execution to finish saving its history. */
const PREVIOUS_RUN_SAVE_MS = 20_000;

const startingByParent = new Map<string, number>();

/** Background children of a parent that are starting and not yet live. */
export function startingChildren(parentId: string): number {
  return startingByParent.get(parentId) ?? 0;
}

/** Holds one of the parent's background slots while a child starts, so parallel starts count each other. */
export async function holdStartSlot<T>(
  parentId: string,
  start: () => Promise<T>,
): Promise<T> {
  startingByParent.set(parentId, startingChildren(parentId) + 1);
  try {
    return await start();
  } finally {
    const left = startingChildren(parentId) - 1;
    if (left) startingByParent.set(parentId, left);
    else startingByParent.delete(parentId);
  }
}

/** Whether `promise` settles within `ms`; false as soon as `signal` aborts. */
async function settlesWithin(
  promise: Promise<void>,
  ms: number,
  signal: AbortSignal | undefined,
): Promise<boolean> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  let onAbort: (() => void) | undefined;
  try {
    return await Promise.race([
      promise.then(
        () => !signal?.aborted,
        () => !signal?.aborted,
      ),
      new Promise<boolean>((resolve) => {
        timer = setTimeout(() => resolve(false), ms);
        onAbort = () => resolve(false);
        if (signal?.aborted) onAbort();
        else signal?.addEventListener("abort", onAbort, { once: true });
      }),
    ]);
  } finally {
    clearTimeout(timer);
    if (onAbort) signal?.removeEventListener("abort", onAbort);
  }
}

export type StopOutcome =
  | { status: "stopped" }
  | { status: "stopping" }
  | { status: "already finished" }
  | { status: "not_found" };

/** A child started without waiting whose result has not been consumed. */
export interface LiveChild {
  childId: string;
  name?: string;
  startedAt: string;
  /** The session that started it. */
  parentId: string;
  /** Started by a blocking spawn: its parent is waiting on the result, so no completion message follows. */
  blocking?: boolean;
  /** How its latest execution ended; unset while it runs. */
  ended?: ChildEnd;
}

export interface ChildEnd {
  outcome: SubagentOutcome;
  stoppedBy?: "parent" | "user";
}

export type ContinueOutcome =
  | { continued: boolean; generation: number }
  | { refused: string };

/**
 * The one seam through which every sub-agent is spawned. The in-process
 * default preserves today's behavior; a durable implementation can swap in
 * deterministic ids, a recording sandbox, and child-workflow scheduling
 * without touching any spawn call site.
 */
export interface SubagentSpawner {
  /** True only when children reuse their parent's session root. */
  readonly sharesSessionRoot?: boolean;

  /**
   * Spawn one child: mint its id, wire a child bus onto the parent, emit the
   * `subagent-spawn` / `subagent-complete` lifecycle, construct the agent by
   * `spec.type`, and return its consumed result.
   */
  spawn<TResult = unknown>(opts: SpawnOptions<TResult>): Promise<TResult>;

  /** Start a child and return once it is addressable; `spawn` is `(await start(opts)).result`. A host without it cannot run children in the background. */
  start?<TResult = unknown>(
    opts: SpawnOptions<TResult>,
  ): Promise<SpawnHandle<TResult>>;

  /** Running children, background ones from {@link start} and blocking ones marked `blocking`. */
  liveChildren?(parentId?: string): readonly LiveChild[];

  /** Every child this spawner started under `rootSessionId`'s run, live or finished, with the session that started it. */
  startedChildren?(rootSessionId: string): readonly LiveChild[];

  /** Aborts `parentId`'s live children, or only `childId`, and returns them; hosts whose children end with the parent's workflow omit it. */
  cancelLive?(parentId: string, childId?: string): readonly LiveChild[];

  /**
   * Delivers `message` to a child `parentId` started. A finished child runs again from its saved
   * history, with the message as its first input, and reports to the parent's inbox as a
   * background child does; a child already starting again gets the message as an inbox message.
   * A host without it cannot continue children.
   */
  continue?(
    parentId: string,
    childId: string,
    message: InboundMessage,
    /** `abortSignal` is the caller's run: a continuation it starts ends with it. */
    opts: { concurrency: number; abortSignal?: AbortSignal },
  ): Promise<ContinueOutcome>;

  /** Stops one child of `parentId` and waits, up to {@link STOP_CONFIRM_TIMEOUT_MS}, for it to unwind. */
  stop?(
    parentId: string,
    childId: string,
    stoppedBy: "parent" | "user",
  ): Promise<StopOutcome>;

  /** Opt in only when spawnBatch holds opts.limiter for each child's entire execution. */
  supportsBatchLimiter?: boolean;

  spawnBatch?<TResult>(
    requests: readonly SpawnOptions<TResult>[],
    opts: {
      concurrency: number;
      abortSignal?: AbortSignal;
      limiter?: <T>(run: () => Promise<T>) => Promise<T>;
    },
  ): Promise<PromiseSettledResult<TResult>[]>;

  /**
   * Run a fan-out with bounded concurrency. Unifies the `pLimit` /
   * `runWithBoundedConcurrency` / sequential mechanisms behind one `concurrency`
   * arg. Failed workers yield `null`, matching the fan-out helpers it replaces.
   */
  spawnMany<TItem, TResult>(
    items: readonly TItem[],
    worker: (item: TItem, index: number) => Promise<TResult>,
    opts: { concurrency: number; abortSignal?: AbortSignal },
  ): Promise<(TResult | null)[]>;
}

export async function spawnBatch<TResult>(
  spawner: SubagentSpawner,
  requests: readonly SpawnOptions<TResult>[],
  opts: { concurrency: number; abortSignal?: AbortSignal },
  limiter?: <T>(run: () => Promise<T>) => Promise<T>,
): Promise<PromiseSettledResult<TResult>[]> {
  if (spawner.spawnBatch) {
    if (limiter && !spawner.supportsBatchLimiter) {
      throw new Error(
        "Batch spawner must support the shared child limiter before scheduling limited batches",
      );
    }
    return spawner.spawnBatch(requests, { ...opts, limiter });
  }
  const results = await spawner.spawnMany(
    requests,
    async (request) => {
      try {
        const run = () => spawner.spawn(request);
        return {
          status: "fulfilled",
          value: await (limiter ? limiter(run) : run()),
        } as const;
      } catch (reason) {
        return { status: "rejected", reason } as const;
      }
    },
    opts,
  );
  return results.map((result) => {
    if (result === null) {
      opts.abortSignal?.throwIfAborted();
      throw new Error("Subagent batch lost a result");
    }
    return result;
  });
}

// ---------------------------------------------------------------------------
// Spawned pentest worker (closure-free)
// ---------------------------------------------------------------------------

/**
 * The serializable subset of a pentest {@link SubagentSpec} — everything a
 * durable caller can carry across a child-workflow boundary. `findingsRegistry`
 * and `browserSession` are live objects, not serializable, so they live on
 * {@link SpawnedPentestWorkerInput} instead.
 */
export type SpawnedPentestWorkerSpec = Omit<
  Extract<LegacySubagentSpec, { type: "pentest" }>,
  "type" | "findingsRegistry" | "browserSession"
>;

/**
 * Explicit, serializable-by-the-caller input for {@link runSpawnedPentestWorker}
 * — everything the `spawn_pentest_agent` worker path reads today, with no
 * reads of the spawner's own enclosing scope. A durable caller rebuilds
 * `hooks` and `seams` on its own side and runs the worker as a child workflow.
 */
export interface SpawnedPentestWorkerInput {
  model: AIModel;
  session: SessionInfo;
  authConfig?: AIAuthConfig;
  abortSignal?: AbortSignal;
  eventBus?: AgentEventBus;
  subagentId?: string;
  subagentName?: string;
  findingsRegistry?: FindingsRegistry;
  browserSession?: PlaywrightMcpSession;
  onStepFinish?: StreamTextOnStepFinishCallback<ToolSet>;
  onCacheMetrics?: (metrics: CacheMetrics) => void;
  environmentVariables?: Record<string, string>;
  secretValues?: string[];
  enableThinking?: boolean;
  thinkingEffort?: ThinkingEffort | null;
  openAIReasoningEffort?: OpenAIReasoningEffort | null;
  reasoning?: ReasoningSetting;
  display?: string;
  /** The caller's own {@link AgentHooks} — `backends` is the caller's object. */
  hooks: AgentHooks;
  /** Fan-out / hook seams (`../../workflows/seams.ts`); only `hooksForItem` is consulted here. */
  seams: WorkflowSeams;
  /** Lets the in-process spawner observe its drain promise; unused by a standalone/durable caller. */
  onAgentConstructed?: (agent: OffensiveSecurityAgent<PentestResult>) => void;
}

/**
 * Construct one targeted pentest worker from a spawn spec and consume it —
 * the exact mapping `spawn_pentest_agent`'s in-process worker path uses today,
 * pulled out so a durable caller can run a spawned pentest worker as its own
 * child workflow instead of hand-rolling the construction.
 */
export async function runSpawnedPentestWorker(
  spec: SpawnedPentestWorkerSpec,
  input: SpawnedPentestWorkerInput,
): Promise<PentestResult> {
  const { createAgentFromConfig } = await import("./agentRunner");
  const { targetedPentestWorkerConfig } = await import(
    "../agents/targeted-pentest-worker/config"
  );
  const hooks = resolveItemHooks(input.hooks, input.seams, spec, 0);

  const agentInput = {
    target: spec.target,
    grpc: spec.grpc,
    systemScope: spec.systemScope,
    objectives: spec.objectives,
    context: spec.context,
    role: spec.role,
    findingsRegistry: input.findingsRegistry,
    browserSession: input.browserSession,
    ...getModelSettings(input),
    session: input.session,
    onStepFinish: input.onStepFinish,
    onCacheMetrics: input.onCacheMetrics,
    eventBus: input.eventBus,
    subagentId: input.subagentId,
    subagentName: input.subagentName,
    environmentVariables: input.environmentVariables,
    secretValues: input.secretValues,
    display: input.display,
    ...hooks,
    abortSignal:
      input.abortSignal && hooks.abortSignal
        ? AbortSignal.any([input.abortSignal, hooks.abortSignal])
        : (input.abortSignal ?? hooks.abortSignal),
  };
  const agent = createAgentFromConfig<PentestResult>(
    targetedPentestWorkerConfig,
    agentInput,
    agentInput,
  );

  input.onAgentConstructed?.(agent);
  return agent.consume();
}

// ---------------------------------------------------------------------------
// In-process implementation
// ---------------------------------------------------------------------------

type ChildRuntime = SpawnRuntime & {
  eventBus: AgentEventBus;
  subagentId: string;
  subagentName?: string;
};

interface AgentHandle<TResult> {
  run: () => Promise<TResult>;
  browserSession?: PlaywrightMcpSession;
  retainBrowser?: (run: () => Promise<TResult>) => Promise<TResult>;
  /** Background stream drain, when the child exposes one. */
  drained?: () => Promise<void>;
  /** After the drain: whether the child's last save of its history failed. */
  saveFailed?: () => boolean;
}

type SubagentRunner<T extends SubagentType> = (
  spec: Extract<LegacySubagentSpec, { type: T }>,
  ctx: ChildRuntime,
) => Promise<AgentHandle<unknown>>;

type AnyRunner = (
  spec: LegacySubagentSpec,
  ctx: ChildRuntime,
) => Promise<AgentHandle<unknown>>;

const runPentestChild: SubagentRunner<"pentest"> = async (spec, ctx) => {
  // Delegates construction+consume to runSpawnedPentestWorker (see above);
  // only stashes the constructed agent's `drained` for the drain-grace wait.
  let constructed: OffensiveSecurityAgent<PentestResult> | undefined;
  const workerSpec: SpawnedPentestWorkerSpec = {
    target: spec.target,
    grpc: spec.grpc,
    systemScope: spec.systemScope,
    objectives: spec.objectives,
    context: spec.context,
    role: spec.role,
  };
  const workerInput: SpawnedPentestWorkerInput = {
    ...getModelSettings(ctx),
    session: ctx.session,
    abortSignal: ctx.abortSignal,
    onStepFinish: ctx.onStepFinish,
    onCacheMetrics: ctx.onCacheMetrics,
    eventBus: ctx.eventBus,
    subagentId: ctx.subagentId,
    subagentName: ctx.subagentName,
    findingsRegistry: spec.findingsRegistry,
    browserSession: spec.browserSession,
    environmentVariables: ctx.environmentVariables,
    secretValues: ctx.secretValues,
    display: ctx.display,
    hooks: {
      findingPolicy: ctx.findingPolicy,
      ...inheritRuntime(ctx),
      callbacks: ctx.callbacks,
      sandbox: ctx.sandbox,
    },
    seams: inProcessSeams(),
    onAgentConstructed: (agent) => {
      constructed = agent;
    },
  };
  return {
    run: () => runSpawnedPentestWorker(workerSpec, workerInput),
    drained: () => constructed?.drained ?? Promise.resolve(),
  };
};

const runCodeChild: SubagentRunner<"code"> = async (spec, ctx) => {
  const { createAgentFromConfig } = await import("./agentRunner");
  const { codeAgentConfig } = await import("../agents/code-agent/config");
  const agentInput = {
    findingPolicy: ctx.findingPolicy,
    codebasePath: spec.codebasePath,
    objective: spec.objective,
    system: spec.system,
    responseSchema: spec.responseSchema,
    stopWhen: spec.stopWhen,
    excludeTools: spec.excludeTools,
    projectThreatModel: spec.projectThreatModel,
    attackSurfaceRegistry: spec.attackSurfaceRegistry,
    ...getModelSettings(ctx),
    session: ctx.session,
    abortSignal: ctx.abortSignal,
    eventBus: ctx.eventBus,
    subagentId: ctx.subagentId,
    subagentName: ctx.subagentName,
    sandbox: ctx.sandbox,
    ...inheritRuntime(ctx),
    onStepFinish: ctx.onStepFinish,
    onCacheMetrics: ctx.onCacheMetrics,
  };
  const agent = createAgentFromConfig(codeAgentConfig, agentInput, agentInput);
  return { run: () => agent.consume(), drained: () => agent.drained };
};

const runReconWorkerChild: SubagentRunner<"recon-worker"> = async (
  spec,
  ctx,
) => {
  const { createAgentFromConfig } = await import("./agentRunner");
  const { reconWorkerConfig } = await import("../agents/recon-worker/config");
  const agentInput = {
    goal: spec.goal,
    target: spec.target,
    codebasePath: spec.codebasePath,
    excludeTools: spec.excludeTools,
    attackSurfaceRegistry: spec.attackSurfaceRegistry,
    ...getModelSettings(ctx),
    session: ctx.session,
    abortSignal: ctx.abortSignal,
    eventBus: ctx.eventBus,
    subagentId: ctx.subagentId,
    subagentName: ctx.subagentName,
    sandbox: ctx.sandbox,
    ...inheritRuntime(ctx),
    credentialManager: ctx.credentialManager,
    environmentVariables: ctx.environmentVariables,
    secretValues: ctx.secretValues,
    onStepFinish: ctx.onStepFinish,
    onCacheMetrics: ctx.onCacheMetrics,
  };
  const agent = createAgentFromConfig<string>(
    reconWorkerConfig,
    agentInput,
    agentInput,
  );
  return {
    run: async () => ({ response: await agent.consume() }),
    drained: () => agent.drained,
  };
};

const runWhiteboxChild: SubagentRunner<"whitebox-attack-surface"> = async (
  spec,
  ctx,
) => {
  const { createAgentFromConfig } = await import("./agentRunner");
  const { whiteboxAttackSurfaceConfig } = await import(
    "../agents/whitebox-attack-surface/config"
  );
  const agentInput = {
    findingPolicy: ctx.findingPolicy,
    codebasePath: spec.codebasePath,
    attackSurfaceRegistry: spec.attackSurfaceRegistry,
    ...getModelSettings(ctx),
    session: ctx.session,
    abortSignal: ctx.abortSignal,
    eventBus: ctx.eventBus,
    subagentId: ctx.subagentId,
    subagentName: ctx.subagentName,
    sandbox: ctx.sandbox,
    ...inheritRuntime(ctx),
  };
  const agent = createAgentFromConfig(
    whiteboxAttackSurfaceConfig,
    agentInput,
    agentInput,
  );
  return { run: () => agent.consume(), drained: () => agent.drained };
};

const runBlackboxChild: SubagentRunner<"blackbox-attack-surface"> = async (
  spec,
  ctx,
) => {
  const { createAgentFromConfig } = await import("./agentRunner");
  const { blackboxAttackSurfaceConfig } = await import(
    "../agents/blackbox-attack-surface/config"
  );
  const agentInput = {
    findingPolicy: ctx.findingPolicy,
    target: spec.target,
    attackSurfaceRegistry: spec.attackSurfaceRegistry,
    ...getModelSettings(ctx),
    session: ctx.session,
    abortSignal: ctx.abortSignal,
    eventBus: ctx.eventBus,
    subagentId: ctx.subagentId,
    sandbox: ctx.sandbox,
    ...inheritRuntime(ctx),
  };
  const agent = createAgentFromConfig(
    blackboxAttackSurfaceConfig,
    agentInput,
    agentInput,
  );
  return { run: () => agent.consume(), drained: () => agent.drained };
};

const runAuthChild: SubagentRunner<"authentication"> = async (spec, ctx) => {
  const { runAuthenticationAgent } = await import("../api/authentication");
  return {
    run: () =>
      runAuthenticationAgent({
        findingPolicy: ctx.findingPolicy,
        target: spec.target,
        authHints: spec.authHints,
        session: ctx.session,
        ...getModelSettings(ctx),
        abortSignal: ctx.abortSignal,
        eventBus: ctx.eventBus,
        subagentId: ctx.subagentId,
        subagentName: ctx.subagentName,
        environmentVariables: ctx.environmentVariables,
        secretValues: ctx.secretValues,
        sandbox: ctx.sandbox,
        ...inheritRuntime(ctx),
      }),
  };
};

const runJudgeChild: SubagentRunner<"finding-judge"> = async (spec, ctx) => {
  const { judgeFinding } = await import("../findings/judge");
  return {
    run: () =>
      judgeFinding(spec.judgeInput, {
        ...getModelSettings(ctx),
        session: ctx.session,
        abortSignal: ctx.abortSignal,
        eventBus: ctx.eventBus,
        subagentId: ctx.subagentId,
        subagentName: ctx.subagentName,
        sandbox: ctx.sandbox,
        ...inheritRuntime(ctx),
        callbacks: ctx.callbacks,
        target: spec.target,
        environmentVariables: ctx.environmentVariables,
        secretValues: ctx.secretValues,
      }),
  };
};

const RUNNERS: { [T in SubagentType]: SubagentRunner<T> } = {
  pentest: runPentestChild,
  code: runCodeChild,
  "recon-worker": runReconWorkerChild,
  "whitebox-attack-surface": runWhiteboxChild,
  "blackbox-attack-surface": runBlackboxChild,
  authentication: runAuthChild,
  "finding-judge": runJudgeChild,
};

async function runNativeChild(
  resolved: ResolvedAgentSpawn,
  agents: Registry<AnyAgentConfig>,
  ctx: ChildRuntime,
  spawner: SubagentSpawner,
  history?: ChildHistory,
): Promise<AgentHandle<unknown>> {
  const { createAgentFromConfig } = await import("./agentRunner");
  const agent = createAgentFromConfig(resolved.config, resolved.input, {
    task: resolved.task,
    messages: history?.messages,
    systemPrompt: history?.systemPrompt,
    recordedEvents: history?.recordedEvents,
    agents,
    findingPolicy: ctx.findingPolicy,
    ...getModelSettings(ctx),
    session: ctx.session,
    abortSignal: ctx.abortSignal,
    eventBus: ctx.eventBus,
    subagentId: ctx.subagentId,
    subagentName: ctx.subagentName,
    sandbox: ctx.sandbox,
    ...inheritRuntime(ctx),
    callbacks: ctx.callbacks,
    credentialManager: ctx.credentialManager,
    credentialReferences: ctx.credentialReferences,
    environmentVariables: ctx.environmentVariables,
    secretValues: ctx.secretValues,
    display: ctx.display,
    onStepFinish: ctx.onStepFinish,
    onCacheMetrics: ctx.onCacheMetrics,
    findingsRegistry: ctx.findingsRegistry,
    attackSurfaceRegistry: ctx.attackSurfaceRegistry,
    projectThreatModel: ctx.projectThreatModel,
    browserSession: ctx.browserSession,
    grpc: ctx.grpc,
    systemScope: ctx.systemScope,
    subagentDepth: ctx.subagentDepth,
    // The child's own spawns resolve in the registry its agent list came from.
    subagentSpawner: spawner,
  });
  return {
    run: () => agent.consume(),
    drained: () => agent.drained,
    browserSession: agent.browserSession,
    saveFailed: () => agent.historySaveFailed,
    retainBrowser: agent.retainBrowserUntil?.bind(agent),
  };
}

function drainBounded(
  drained: Promise<void> | undefined,
  graceMs: number,
): Promise<void> {
  return Promise.race([
    drained?.catch(() => {}) ?? Promise.resolve(),
    new Promise<void>((resolve) => {
      setTimeout(resolve, graceMs).unref?.();
    }),
  ]);
}

/**
 * Default spawner: constructs the real agent and consumes it in-process — a
 * faithful extraction of the hand-rolled `newSessionId → new AgentEventBus →
 * attachChild → new Agent → consume` pattern the tools used before.
 *
 * Optionally takes the `ids` / `browser` {@link WorkflowSeams} (`../../workflows/seams.ts`)
 * so a durable host can mint deterministic child ids and reattach a browser
 * session by scope instead of the in-process defaults (random ULID, no
 * session). Unconfigured, behavior is unchanged from before these seams existed.
 */
class InProcessSubagentSpawner implements SubagentSpawner {
  readonly sharesSessionRoot = true;
  private ordinal = 0;
  private readonly unwound = new Map<string, Promise<StopOutcome>>();
  private readonly live = new Map<
    string,
    { child: LiveChild; stop: AbortController }
  >();
  private readonly started = new Map<
    string,
    { child: LiveChild; rootSessionId: string }
  >();
  /** What started each child whose parent is still running, so it can be continued. */
  private readonly saved = new Map<string, SavedChild>();
  /** Children starting again, with the messages that reached them before their inbox exists. */
  private readonly continuing = new Map<
    string,
    { inbound: InboundMessage[]; outcome: Promise<ContinueOutcome> }
  >();

  constructor(
    private readonly ids: SessionIdFactory = randomSessionIdFactory,
    private readonly browser?: BrowserSessionProvider,
    private readonly agents?: Registry<AnyAgentConfig>,
    private readonly deadlineTimings: DeadlineTimings = DEFAULT_DEADLINE_TIMINGS,
  ) {}

  private mintChildId(name?: string): string {
    return this.ids.newSessionId(name ?? "subagent", this.ordinal++);
  }

  private async agentRegistry(): Promise<Registry<AnyAgentConfig>> {
    // Loaded lazily: the registry imports every agent, which imports this module.
    return this.agents ?? (await import("../registry")).apexRegistries.agents;
  }

  start<TResult = unknown>(
    opts: SpawnOptions<TResult>,
  ): Promise<SpawnHandle<TResult>> {
    return this.track(opts, false);
  }

  private async track<TResult>(
    opts: SpawnOptions<TResult>,
    blocking: boolean,
    history?: ChildHistory,
  ): Promise<
    SpawnHandle<TResult> & {
      drained: () => Promise<void>;
      saveFailed: () => boolean;
    }
  > {
    const stop = new AbortController();
    const { abortSignal } = opts.runtime;
    const handle = await this.begin(
      {
        ...opts,
        runtime: {
          ...opts.runtime,
          abortSignal: abortSignal
            ? AbortSignal.any([abortSignal, stop.signal])
            : stop.signal,
        },
      },
      history,
    );
    const key = handle.childId;
    const parentId =
      opts.parentSessionId ?? opts.parentSubagentId ?? opts.runtime.session.id;
    // Only a parent with an inbox can continue a child, and its finalization forgets them.
    const saved = this.saved.get(key);
    if (history && saved) {
      saved.drained = handle.drained;
      saved.saveFailed = handle.saveFailed;
    } else if (!history && inboxFor(parentId))
      this.saved.set(key, {
        opts: opts as SpawnOptions<unknown>,
        generation: 0,
        drained: handle.drained,
        saveFailed: handle.saveFailed,
      });
    const child: LiveChild = {
      childId: key,
      name: opts.subagentName,
      startedAt: new Date().toISOString(),
      parentId,
      ...(blocking && { blocking }),
    };
    this.live.set(key, { child, stop });
    this.started.set(key, { child, rootSessionId: opts.runtime.session.id });
    const release = (ended: ChildEnd) => {
      this.live.delete(key);
      this.unwound.delete(key);
      this.started.set(key, {
        child: { ...child, ended },
        rootSessionId: opts.runtime.session.id,
      });
    };
    handle.result.then(
      (value) =>
        release({
          outcome: isChildDeadlineResult(value)
            ? "stopped-for-time"
            : opts.resolveStatus?.(value) === "failed"
              ? "failed"
              : "completed",
        }),
      (error) =>
        release(
          error instanceof StoppedByParentError
            ? { outcome: "stopped", stoppedBy: error.stoppedBy }
            : { outcome: "failed" },
        ),
    );
    this.unwound.set(
      key,
      handle.result.then(
        () => ({ status: "already finished" }),
        () => ({ status: "stopped" }),
      ),
    );
    return handle;
  }

  liveChildren(parentId?: string): readonly LiveChild[] {
    return [...this.live.values()]
      .map(({ child }) => child)
      .filter((child) => parentId === undefined || child.parentId === parentId);
  }

  startedChildren(rootSessionId: string): readonly LiveChild[] {
    return [...this.started.values()]
      .filter((s) => s.rootSessionId === rootSessionId)
      .map((s) => s.child);
  }

  cancelLive(parentId: string, childId?: string): readonly LiveChild[] {
    // Called without a child when the parent finishes: its children can no longer be continued.
    if (childId === undefined)
      for (const [id, { child }] of this.started)
        if (child.parentId === parentId) this.saved.delete(id);
    const cancelled = this.liveChildren(parentId).filter(
      (child) => childId === undefined || child.childId === childId,
    );
    for (const child of cancelled)
      this.live
        .get(child.childId)
        ?.stop.abort(
          childId
            ? new StoppedByParentError()
            : new Error("Its parent agent finished"),
        );
    return cancelled;
  }

  async continue(
    parentId: string,
    childId: string,
    message: InboundMessage,
    {
      concurrency,
      abortSignal,
    }: { concurrency: number; abortSignal?: AbortSignal },
  ): Promise<ContinueOutcome> {
    const saved = this.saved.get(childId);
    const started = this.started.get(childId);
    if (!saved || started?.child.parentId !== parentId)
      return {
        refused: `Session ${childId} was not started by this run, so it cannot be continued here.`,
      };
    const pending = this.continuing.get(childId);
    if (pending) {
      pending.inbound.push(message);
      const outcome = await pending.outcome;
      return "refused" in outcome
        ? outcome
        : { continued: false, generation: outcome.generation };
    }
    const { ended } = started.child;
    if (!ended)
      return {
        refused: `Session ${childId} is still starting; message it again after your next step.`,
      };
    const parentInbox = inboxFor(parentId);
    if (!parentInbox)
      return {
        refused:
          "This run has no inbox to deliver a continued agent's report to.",
      };
    const busy = this.liveChildren(parentId).filter((c) => !c.blocking);
    if (busy.length + startingChildren(parentId) >= concurrency)
      return {
        refused: `Concurrent subagent limit reached (${concurrency}). Do not retry; wait for a completion message.`,
      };
    const inbound = [message];
    const outcome = holdStartSlot(parentId, () =>
      this.restart(childId, saved, inbound, parentInbox, abortSignal),
    );
    this.continuing.set(childId, { inbound, outcome });
    return outcome;
  }

  private async restart(
    childId: string,
    saved: SavedChild,
    inbound: InboundMessage[],
    parentInbox: InProcessInbox,
    parentSignal: AbortSignal | undefined,
  ): Promise<ContinueOutcome> {
    const { opts } = saved;
    const agent = opts.spec.type === "agent" ? opts.spec.agent : opts.spec.type;
    // The previous execution can return its answer before it has saved its last step.
    const previousSaved = await settlesWithin(
      saved.drained(),
      PREVIOUS_RUN_SAVE_MS,
      parentSignal,
    );
    // Its parent was stopped, or finished and forgot it, while it waited.
    if (parentSignal?.aborted || this.saved.get(childId) !== saved) {
      this.continuing.delete(childId);
      return {
        refused: `Session ${childId} was not continued: this run is stopping.`,
      };
    }
    if (!previousSaved) {
      this.continuing.delete(childId);
      return {
        refused: `Session ${childId} is still saving its previous run; message it again after your next step.`,
      };
    }
    // Never continue from a history that is missing, unreadable or behind: the child would restart without it.
    const messages = saved.saveFailed()
      ? []
      : loadSubagentMessages(opts.runtime.session, childId);
    const recordedEvents = loadSubagentEvents(opts.runtime.session, childId);
    if (messages.length === 0 || !recordedEvents) {
      this.continuing.delete(childId);
      return {
        refused: `Session ${childId} cannot be continued: its saved history could not be read or its last save failed. Start a new agent for this work.`,
      };
    }
    saved.generation++;
    const { generation } = saved;
    let output = "";
    let handle: SpawnHandle<unknown>;
    try {
      handle = await this.track(
        {
          ...opts,
          subagentId: childId,
          // The first run's hooks and signal belonged to that run; this one ends with its caller.
          onConsumed: undefined,
          onError: undefined,
          runtime: { ...opts.runtime, abortSignal: parentSignal },
          beforeConsume: (bus) => {
            opts.beforeConsume?.(bus);
            bus.on("text-delta", (delta) => {
              if (!delta.subagentId || delta.subagentId === childId)
                output += delta.text;
            });
          },
        },
        false,
        {
          generation,
          inbound,
          messages: closeDanglingToolCalls(messages),
          recordedEvents,
          systemPrompt: loadSubagentSystemPrompt(opts.runtime.session, childId),
        },
      );
    } catch (error) {
      this.continuing.delete(childId);
      if (!(error instanceof AgentSpawnError)) throw error;
      return { refused: `${agent} could not be continued: ${error.message}` };
    }
    const report = (settled: PromiseSettledResult<unknown>) => {
      const payload = spawnedAgentResult(agent, childId, output, settled);
      parentInbox.push(
        completionMessage({
          childId,
          name: opts.subagentName ?? agent,
          generation,
          payload:
            settled.status === "fulfilled" &&
            opts.resolveStatus?.(settled.value) === "failed"
              ? { ...payload, success: false }
              : payload,
          stopped:
            settled.status === "rejected" &&
            settled.reason instanceof StoppedByParentError,
        }),
      );
    };
    handle.result.then(
      (value) => report({ status: "fulfilled", value }),
      (reason) => report({ status: "rejected", reason }),
    );
    return { continued: true, generation };
  }

  async stop(
    parentId: string,
    childId: string,
    stoppedBy: "parent" | "user",
  ): Promise<StopOutcome> {
    const live = this.live.get(childId);
    const unwound = this.unwound.get(childId);
    if (!unwound || live?.child.parentId !== parentId)
      return this.started.get(childId)?.child.parentId === parentId
        ? { status: "already finished" }
        : { status: "not_found" };
    live.stop.abort(new StoppedByParentError(stoppedBy));
    let timer: ReturnType<typeof setTimeout> | undefined;
    const unconfirmed = new Promise<StopOutcome>((resolve) => {
      timer = setTimeout(
        () => resolve({ status: "stopping" }),
        STOP_CONFIRM_TIMEOUT_MS,
      );
    });
    try {
      return await Promise.race([unwound, unconfirmed]);
    } finally {
      clearTimeout(timer);
    }
  }

  async spawn<TResult = unknown>(
    opts: SpawnOptions<TResult>,
  ): Promise<TResult> {
    return (await this.track(opts, true)).result;
  }

  private async begin<TResult>(
    opts: SpawnOptions<TResult>,
    history?: ChildHistory,
  ): Promise<
    SpawnHandle<TResult> & {
      drained: () => Promise<void>;
      saveFailed: () => boolean;
    }
  > {
    if (history && opts.spec.type !== "agent")
      throw new AgentSpawnError(
        "Only an agent spawned by name can be continued.",
      );
    const agents =
      opts.spec.type === "agent" ? await this.agentRegistry() : undefined;
    // Resolved before any lifecycle event, so a bad spawn never shows a child.
    const named =
      opts.spec.type === "agent" && agents
        ? resolveNamedAgent(agents, opts.spec)
        : undefined;
    const childId = opts.subagentId ?? this.mintChildId(opts.subagentName);
    opts.onSpawned?.(childId);
    const parentSessionId =
      opts.parentSessionId ?? opts.parentSubagentId ?? opts.runtime.session.id;

    const lifecycleBase = {
      subagentId: childId,
      ...(opts.stampChildSessionId ? { sessionId: childId } : {}),
      ...(opts.parentSubagentId !== undefined
        ? { parentSubagentId: opts.parentSubagentId }
        : {}),
      ...(parentSessionId !== undefined ? { parentSessionId } : {}),
    };

    // A continued child keeps the reference its first spawn gave it.
    if (!history)
      opts.parentBus?.emit("subagent-spawn", {
        ...lifecycleBase,
        ...(opts.parentToolCallId !== undefined
          ? { parentToolCallId: opts.parentToolCallId }
          : {}),
        name: opts.subagentName,
        input: opts.lifecycleInput,
      });

    let handle: AgentHandle<unknown> | undefined;
    const result = (async (): Promise<TResult> => {
      let deadline: DeadlineWatch | undefined;
      let connectorTools = opts.runtime.connectorTools;
      try {
        connectorTools = selectConnectorTools(
          opts.runtime.connectorTools,
          opts.connectorTools ??
            named?.connectors ??
            defaultConnectorToolSelection(
              (opts.spec as LegacySubagentSpec).type,
            ),
        );
        const childBus = new AgentEventBus();
        AgentEventBus.attachChild(childBus, opts.parentBus, childId);
        // Kept beside its messages, so a continuation is sent the same system prompt.
        childBus.on("run-prompt", (event) => {
          if (event.subagentId === childId)
            saveSubagentSystemPrompt(
              opts.runtime.session,
              childId,
              event.system,
            );
        });

        let childRuntime: ChildRuntime = {
          ...opts.runtime,
          connectorTools,
          eventBus: childBus,
          subagentId: childId,
          subagentName: opts.subagentName,
        };
        if (named?.deadline) {
          deadline = new DeadlineWatch(
            named.config.name,
            named.deadline,
            this.deadlineTimings,
            childBus,
            childId,
          );
          childRuntime = {
            ...childRuntime,
            abortSignal: opts.runtime.abortSignal
              ? AbortSignal.any([opts.runtime.abortSignal, deadline.signal])
              : deadline.signal,
            languageModelMiddleware: [
              ...[opts.runtime.languageModelMiddleware ?? []].flat(),
              deadline.middleware,
            ],
          };
        }

        let inheritedBrowser = childRuntime.browserSession;
        if (named && agents) {
          // A pentest worker with no shared browser reattaches the one its scope owns.
          if (
            named.config.name === "targeted-pentest-worker" &&
            !childRuntime.browserSession
          )
            childRuntime = {
              ...childRuntime,
              browserSession: this.browser?.forChild({
                subagentId: childId,
                subagentName: opts.subagentName,
              }),
            };
          inheritedBrowser = childRuntime.browserSession;
          handle = await runNativeChild(
            named,
            agents,
            childRuntime,
            this,
            history,
          );
        } else {
          // Replay only: a typed spec journaled before spawn-by-name; delete 14 days after this ships.
          const typed = opts.spec as LegacySubagentSpec;
          const spec =
            typed.type === "pentest" && !typed.browserSession && this.browser
              ? {
                  ...typed,
                  browserSession: this.browser.forChild({
                    subagentId: childId,
                    subagentName: opts.subagentName,
                  }),
                }
              : typed;
          const runner = RUNNERS[spec.type] as unknown as AnyRunner;
          if (spec.type === "pentest") inheritedBrowser = spec.browserSession;
          handle = await runner(spec, childRuntime);
        }

        if (history) {
          const inbox = inboxFor(childId);
          if (!inbox)
            throw new Error(
              `A continued agent ${childId} has no inbox for its first message`,
            );
          for (const message of history.inbound.splice(0)) inbox.push(message);
          this.continuing.delete(childId);
        }
        opts.beforeConsume?.(childBus);

        const run = handle.run;
        deadline?.start();
        const consume = () =>
          opts.parentToolCallId && parentSessionId
            ? runWithNativeRolloutSession(
                {
                  sessionId: childId,
                  parentSessionId,
                  parentToolCallId: opts.parentToolCallId,
                },
                run,
              )
            : run();
        const settle = () => {
          const consumed = consume();
          return deadline
            ? settleDeadline(consumed, deadline, opts.runtime.abortSignal)
            : consumed;
        };
        const binding = opts.actorHandoff;
        const childHandle = handle;
        const result = (await (binding
          ? (() => {
              const sandbox = childRuntime.sandbox;
              const coordinator = sandbox
                ? sandboxActorHandoffCoordinator(sandbox)
                : inheritedBrowser
                  ? inheritedBrowserGuard(inheritedBrowser)
                  : separateBrowserGuard;
              const browser =
                sandbox ?? inheritedBrowser ?? childHandle.browserSession;
              const probe = binding.probe;
              const guarded = () =>
                guardActorHandoff(
                  binding,
                  (execute) =>
                    coordinator.runCheckWithActorGuard({
                      checkKey: binding.checkKey,
                      expectedActorRef: binding.expectedActorRef,
                      probe: probe && (() => probe(browser)),
                      execute,
                    }),
                  settle,
                );
              return childHandle.retainBrowser?.(guarded) ?? guarded();
            })()
          : settle())) as TResult;
        await opts.onConsumed?.(result);
        if (opts.drainGraceMs != null) {
          await drainBounded(handle.drained?.(), opts.drainGraceMs);
        }
        opts.parentBus?.emit("subagent-complete", {
          ...lifecycleBase,
          status:
            opts.resolveStatus?.(result) ??
            (isChildDeadlineResult(result) ? "failed" : "completed"),
        });
        return result;
      } catch (error) {
        if (history) this.continuing.delete(childId);
        try {
          await opts.onError?.(error);
          if (opts.drainGraceMs != null) {
            await drainBounded(handle?.drained?.(), opts.drainGraceMs);
          }
        } finally {
          opts.parentBus?.emit("subagent-complete", {
            ...lifecycleBase,
            status: "failed",
            ...(error instanceof StoppedByParentError && { stopped: true }),
          });
        }
        throw error;
      } finally {
        deadline?.dispose();
        if (connectorTools && connectorTools !== opts.runtime.connectorTools) {
          await connectorTools.close?.().catch((error: unknown) => {
            log.warn("Closing a child's connector tools failed", {
              subagentId: childId,
              error: error instanceof Error ? error.message : String(error),
            });
          });
        }
      }
    })();
    return {
      childId,
      result,
      drained: () => handle?.drained?.() ?? Promise.resolve(),
      saveFailed: () => handle?.saveFailed?.() ?? false,
    };
  }

  spawnMany<TItem, TResult>(
    items: readonly TItem[],
    worker: (item: TItem, index: number) => Promise<TResult>,
    opts: { concurrency: number; abortSignal?: AbortSignal },
  ): Promise<(TResult | null)[]> {
    return runWithBoundedConcurrency(
      items as TItem[],
      opts.concurrency,
      worker,
      opts.abortSignal,
    );
  }
}

/** The abort reason of a child stopped by its parent with stop_agent, or by a user. */
export class StoppedByParentError extends Error {
  constructor(readonly stoppedBy: "parent" | "user" = "parent") {
    super(
      stoppedBy === "user"
        ? "Stopped by a user"
        : "Stopped by its parent agent",
    );
    this.name = "StoppedByParentError";
  }
}

/** What started a child, so its parent can continue it. */
interface SavedChild {
  opts: SpawnOptions<unknown>;
  generation: number;
  /** Settles once the latest execution has finished saving its history. */
  drained: () => Promise<void>;
  /** Whether the latest execution's last save of its history failed. */
  saveFailed: () => boolean;
}

/** The saved history a continued child runs from, and the messages it reads first. */
interface ChildHistory {
  messages: ModelMessage[];
  /** Undefined for a child saved before its system prompt was kept: it is rebuilt. */
  systemPrompt?: string;
  /** What its earlier runs recorded, replayed into its trackers. */
  recordedEvents?: RecordedEvent[];
  generation: number;
  inbound: InboundMessage[];
}

const MAX_COMPLETION_CHARS = 20_000;

/** What a child spawned by name reports: the value a blocking spawn_agent returns. */
export function spawnedAgentResult(
  agent: string,
  subagentId: string,
  output: string,
  settled: PromiseSettledResult<unknown>,
):
  | {
      success: true;
      agent: string;
      subagentId: string;
      output: string;
      result: unknown;
    }
  | ({ success: false; subagentId: string } & ChildDeadlineResult)
  | {
      success: false;
      stopped: true;
      subagentId: string;
      output: string;
      status: "stopped";
    }
  | {
      success: false;
      agent: string;
      subagentId: string;
      output: string;
      error: string;
      stopped?: true;
    } {
  if (settled.status === "rejected") {
    const { reason } = settled;
    return {
      success: false,
      agent,
      subagentId,
      output,
      error: reason instanceof Error ? reason.message : String(reason),
      ...(reason instanceof StoppedByParentError && { stopped: true as const }),
    };
  }
  const { value } = settled;
  if (isChildDeadlineResult(value))
    return { success: false, subagentId, ...value };
  // A host that resolves a user-stopped blocking child rather than rejecting it returns `{ status: "stopped" }`.
  if ((value as { status?: unknown } | null)?.status === "stopped")
    return {
      ...(value as object),
      success: false,
      stopped: true,
      subagentId,
      output,
      status: "stopped",
    };
  return { success: true, agent, subagentId, output, result: value };
}

/** A background child's completion as its parent's inbox receives it, one id per execution. */
export function completionMessage(completion: {
  childId: string;
  name: string;
  generation: number;
  payload: { success: boolean; output?: unknown };
  stopped: boolean;
}): InboundMessage {
  const { childId, generation, payload } = completion;
  // Only the free-text output is clipped; the structured result stays whole so its ids can be cited.
  const clipped =
    typeof payload.output === "string"
      ? { ...payload, output: payload.output.slice(0, MAX_COMPLETION_CHARS) }
      : payload;
  return {
    id: generation
      ? `${childId}:completion:${generation}`
      : `${childId}:completion`,
    origin: "subagent-completed",
    from: { sessionId: childId, name: completion.name },
    outcome: completion.stopped
      ? "stopped"
      : isChildDeadlineResult(payload)
        ? "stopped-for-time"
        : payload.success
          ? "completed"
          : "failed",
    ...(generation ? { generation } : {}),
    text: JSON.stringify(clipped),
    createdAt: new Date().toISOString(),
  };
}

/** A child stopped for time returns a structured result instead of its abort error. */
async function settleDeadline(
  consumed: Promise<unknown>,
  deadline: DeadlineWatch,
  parentSignal: AbortSignal | undefined,
): Promise<unknown> {
  try {
    const result = await consumed;
    return deadline.stopped ? deadline.result(result) : result;
  } catch (error) {
    if (deadline.stopped && !parentSignal?.aborted) return deadline.result();
    throw error;
  }
}

/** Shared default used by every spawn call site when none is injected. */
export const inProcessSubagentSpawner = new InProcessSubagentSpawner();

/**
 * Build an in-process spawner wired to the `ids` / `browser` seams of a
 * {@link WorkflowSeams} (`../../workflows/seams.ts`), e.g.
 * `createInProcessSubagentSpawner(inProcessSeams({ ids: myFactory }))`.
 * `options.agents` is the registry spawns by name resolve against (default:
 * Apex's agents).
 */
export function createInProcessSubagentSpawner(
  seams?: Partial<Pick<WorkflowSeams, "ids" | "browser">>,
  options?: {
    agents?: Registry<AnyAgentConfig>;
    deadlineTimings?: Partial<DeadlineTimings>;
  },
): SubagentSpawner &
  Required<
    Pick<
      SubagentSpawner,
      "start" | "liveChildren" | "startedChildren" | "continue"
    >
  > {
  return new InProcessSubagentSpawner(
    seams?.ids,
    seams?.browser,
    options?.agents,
    { ...DEFAULT_DEADLINE_TIMINGS, ...options?.deadlineTimings },
  );
}
