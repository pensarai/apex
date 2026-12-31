import type {
  StopCondition,
  StreamTextOnStepFinishCallback,
  StreamTextResult,
  ToolSet,
} from "ai";
import type { z } from "zod";
import type { ApexAgentName } from "../agents";
import type { GrpcPentestContext } from "../attack-surface/grpcSchema";
import type { CredentialReference } from "../credentials";
import type { AgentEventMap } from "../eventBus";
import type { FindingsRegistry } from "../findings/registry";
import type { SpawnedAgentResult } from "../harness/findingAttribution";
import type { ToolCallRecord } from "../harness/toolCallLog";
import type {
  Finding,
  FindingPolicy,
  SystemPentestScope,
} from "../harness/types";
import type { SessionInfo } from "../session";
import type { ApexSkillName } from "../skills";
import type { ToolName } from "../tools";
import type { ToolBackends } from "../tools/backends/types";
import type {
  BrowserEngine,
  PlaywrightMcpSession,
} from "../tools/playwrightMcp";
import type { UnifiedSandbox } from "../tools/sandbox";

/** The names an agent config may reference. Each host supplies its own unions. */
export interface Names {
  tool: string;
  skill: string;
  agent: string;
  toolset: string;
}

export type ApexToolName = ToolName;
export type { ApexAgentName, ApexSkillName };

export type ApexNames = {
  tool: ApexToolName;
  skill: ApexSkillName;
  agent: ApexAgentName;
  toolset: never;
};

/**
 * Fails `tsc` at the use site when two name unions overlap, naming the
 * overlap: `const ok: AssertDisjoint<ApexToolName, ConsoleToolName> = true;`
 */
export type AssertDisjoint<A extends string, B extends string> = [
  Extract<A, B>,
] extends [never]
  ? true
  : { overlappingNames: Extract<A, B> };

// Methods (not function-typed properties) throughout, so a config typed on
// its own input stays assignable to the registry's `AnyAgentConfig`.

/** What the run may do; set by the operator, never by the model. */
export interface AgentRunPolicy {
  allowDestructiveActions: boolean;
  allowRateLimitTesting: boolean;
}

/**
 * Per-run facts the host passes to every hook and to `prompt.task`. A host
 * with more to pass extends this interface and types its configs on it.
 */
export interface AgentRunContext {
  session: SessionInfo;
  subagentId?: string;
  subagentName?: string;
  backends?: ToolBackends;
  /** Root of the run's recon artifacts; unset means `<session>/assets`. */
  attackSurfaceArtifactsPath?: string;
  sandbox?: UnifiedSandbox;
  policy: AgentRunPolicy;
  /** The operator's credentials as prompt text; never secret values. */
  credentialsText?: string;
  /** The run's credentials as references: the host's, else the credential manager's. Never secret values. */
  credentialReferences?: CredentialReference[];
  /** Names, never values, of the environment variables the run exposes. */
  environmentVariableNames?: readonly string[];
  /** Names of the extra (host-injected) tools the run was given, such as the attack surface map tools. Always set by `agentRunContext`. */
  extraToolNames?: readonly string[];
  findingPolicy?: FindingPolicy;
  /** Findings already documented in this run, for the prompt. */
  knownFindings: readonly Finding[];
  callbackDomains: readonly string[];
  grpc?: GrpcPentestContext;
  systemScope?: SystemPentestScope;
  findingsRegistry?: FindingsRegistry;
  /** A browser shared with the parent; the child does not own it. */
  browserSession?: PlaywrightMcpSession;
  /** Ids of the findings this run documented so far (finding file names without extension). */
  documentedFindingIds(): readonly string[];
  /** Titles of findings this run documented, including those its workers returned. */
  documentedFindingTitles: Set<string>;
  /** Children this run spawned by name so far, with the findings each documented. */
  spawnedAgents(): readonly SpawnedAgentResult[];
  /** Tool calls this run made so far that returned a result, children's excluded. */
  toolCalls(): readonly ToolCallRecord[];
}

/** Tools added for one run, and the stop condition that goes with them. */
export interface AgentRunTools {
  tools: ToolSet;
  stopWhen?: StopCondition<ToolSet> | StopCondition<ToolSet>[];
}

/** A prompt computed from input while builders migrate to static files. */
export interface PromptBuilder<I, R extends AgentRunContext = AgentRunContext> {
  build(input: I, run?: R): { system?: string; task: string };
}

export interface StaticPrompt<I, R extends AgentRunContext = AgentRunContext> {
  /** Path to a `.md` file, or the literal system prompt. */
  system: string;
  task?(input: I, run?: R): string;
}

export type AgentPrompt<I, R extends AgentRunContext = AgentRunContext> =
  | StaticPrompt<I, R>
  | PromptBuilder<I, R>;

export interface AgentLimits {
  /** Absent: no step cap; the run ends on its response tool or other stops. */
  steps?: number;
  /** Wall-clock budget for one run of this agent. */
  timeMinutes?: number;
  onDeadline?: "wrap-up" | "stop";
  subagentConcurrency?: number;
  maxSubagentDepth?: number;
}

/** The code a config cannot express as data. `run` is absent only outside a run (e.g. a parent's scope check). */
export interface AgentHooks<I, O, R extends AgentRunContext = AgentRunContext> {
  target?(input: I, run?: R): string | undefined;
  browserEngine?(input: I, run?: R): BrowserEngine | undefined;
  cwd?(input: I, run?: R): string | undefined;
  fileRoot?(input: I, run?: R): string | undefined;
  extraTools?(input: I, run: R): AgentRunTools | undefined;
  /** Narrows the declared roster; the response and report_error tools and `extraTools` are added after. */
  activeTools?(input: I, tools: readonly string[], run: R): readonly string[];
  /** Folds a spawn's task into the input, for a prompt that places the task itself; the task is then not appended. */
  withTask?(input: I, task: string): I;
  /** Returns an error message for the model, or undefined when the answer is acceptable. */
  validateResponse?(
    input: I,
    answer: O,
    run?: R,
  ): string | undefined | Promise<string | undefined>;
  /** False: this run installs no response validator (the response tool describes itself differently with one). */
  validatesResponse?(input: I, run: R): boolean;
  /** Runs once per run, after the host's `extendRun` and before the prompt; may have side effects. */
  setup?(
    input: I,
    run: AgentRunContext,
    priorToolResults?: readonly Readonly<AgentEventMap["tool-result"]>[],
  ): R;
  stopWhen?(
    input: I,
    run: R,
  ): StopCondition<ToolSet> | StopCondition<ToolSet>[] | undefined;
  /** `next` is the caller's own step callback; call it to keep it firing. */
  onStepFinish?(
    input: I,
    run: R,
    next: StreamTextOnStepFinishCallback<ToolSet> | undefined,
  ): StreamTextOnStepFinishCallback<ToolSet> | undefined;
  subagentId?(input: I, run: R): string | undefined;
  subagentName?(input: I, run: R): string | undefined;
  resolveResult?(
    input: I,
    answer: O | undefined,
    stream: StreamTextResult<ToolSet, never>,
    run?: R,
  ): unknown;
}

/** Picks the schema per run; undefined means no structured output. A method type, so configs stay assignable to `AnyAgentConfig`. */
type OutputSchemaBuilder<I, O, R extends AgentRunContext> = {
  build(input: I, run: R): z.ZodType<O> | undefined;
}["build"];

interface AgentConfigFields<
  N extends Names,
  I,
  O,
  R extends AgentRunContext = AgentRunContext,
> {
  name: string;
  /** Routing hint shown to parents and pickers. */
  description: string;
  input?: z.ZodType<I>;
  tools: readonly N["tool"][];
  toolsets?: readonly N["toolset"][];
  /** Explicit; there is no "all". */
  skills: readonly N["skill"][];
  /** Children it may spawn; its own name allows a copy. */
  agents?: readonly N["agent"][];
  connectors?: "inherit" | "none";
  output?: z.ZodType<O> | OutputSchemaBuilder<I, O, R>;
  approval?: "human" | "none";
  /** Allows a trusted host to bind goals for this run; never grants authority to spawned copies. */
  goals?: true;
  /** Tools besides `response` whose call ends the run. The harness stops on an accepted call and refuses one while messages are queued or background children run. */
  runEndingTools?: readonly N["tool"][];
  hooks?: AgentHooks<I, O, R>;
}

export interface NativeAgentConfig<
  N extends Names = ApexNames,
  I = unknown,
  O = unknown,
  R extends AgentRunContext = AgentRunContext,
> extends AgentConfigFields<N, I, O, R> {
  prompt: AgentPrompt<I, R>;
  limits: AgentLimits;
  /** With `output`: ask the model once more for the response when a run ends without one. */
  recoverIncompleteResponse?: boolean;
  /** Each tool result shows its toolCallId so the response can cite the calls it rests on; tools run directly, since code-mode results carry no citable ID. */
  citesToolCalls?: boolean;
  /** With `output`: false drops the `report_error` tool and its stop. Default true. */
  reportError?: boolean;
}

export type AgentConfig<
  N extends Names = ApexNames,
  I = unknown,
  O = unknown,
> = NativeAgentConfig<N, I, O>;

/** What a registry stores: any config, over any host's names. */
export type AnyAgentConfig = AgentConfig<Names, unknown, unknown>;

export const defineAgentConfig = <
  N extends Names = ApexNames,
  I = unknown,
  O = unknown,
  R extends AgentRunContext = AgentRunContext,
>(
  config: NativeAgentConfig<N, I, O, R>,
): NativeAgentConfig<N, I, O, R> => config;

/** The run context a hook gets inside a run; absent only outside one. */
export function requireRun<R extends AgentRunContext>(run: R | undefined): R {
  if (!run) throw new Error("This hook needs the run context");
  return run;
}
