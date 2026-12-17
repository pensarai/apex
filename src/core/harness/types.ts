import type {
  FinishReason,
  LanguageModelMiddleware,
  ModelMessage,
  StopCondition,
  StreamTextOnFinishCallback,
  StreamTextResult,
  ToolChoice,
  ToolSet,
} from "ai";
import { z } from "zod";
import { AttackPathSchema } from "../../lib/attack-path/types";
import { CweEntrySchema, ValidatedCweEntrySchema } from "../../lib/cwe/types";
import { EvidenceFileEntrySchema } from "../../lib/evidence/types";
import type {
  AgentHarness,
  AgentToolProtocolPreference,
  AIAuthConfig,
  AIModel,
  CacheMetrics,
  InferenceRecorder,
  OpenAIReasoningEffort,
  ReasoningSetting,
  StreamResponseOpts,
  ThinkingEffort,
  UsageRecorder,
} from "../ai";
import type { GrpcPentestContext } from "../attack-surface/grpcSchema";
import type { CodeCellResult } from "../code-mode";
import type { ConnectorToolProvider } from "../connectors";
import type { CredentialManager, CredentialReference } from "../credentials";
import type { AgentEventBus } from "../eventBus";
import type { AttackSurfaceRegistry } from "../findings/attackSurfaceRegistry";
import type { FindingsRegistry } from "../findings/registry";
import type { ApprovalGate } from "../operator";
import type { PromptInjectionLibrary } from "../prompt-injections";
import type { AnyAgentConfig } from "../registry/agentConfig";
import type { RunContextRecorder } from "../runtime/runContext";
import type { ToolExecutionRecorder } from "../runtime/runToolStore";
import type { SessionConfig, SessionInfo } from "../session";
import type { SkillsRegistry } from "../skills/registry";
import type {
  BrowserEngine,
  PlaywrightMcpSession,
  ToolName,
  UnifiedSandbox,
} from "../tools";
import type { CallbackBackend, ToolBackends } from "../tools/backends/types";
import type { EmailAdapterResolver } from "../tools/email/adapters";
import type { ResponseValidator } from "../tools/response";
import type { SmsInbox } from "../tools/smsInbox";
import type { AgentInbox } from "./inbox";
import type { RecordedEvent } from "./recordedEvents";
import type { SubagentDepth } from "./subagentDepth";
import type { SubagentSpawner } from "./subagentSpawner";
import type { SuppliedContext } from "./suppliedContext";

// Backward-compatible Finding schema (toolCallDescription is optional for parsing old findings)
export const ApexFindingObject = z.object({
  title: z.string(),
  severity: z.preprocess(
    (val) => {
      if (typeof val === "string") {
        const upper = val.toUpperCase();
        if (upper.includes("CRITICAL")) return "CRITICAL";
        if (upper.includes("HIGH")) return "HIGH";
        if (upper.includes("MEDIUM")) return "MEDIUM";
        if (upper.includes("LOW")) return "LOW";
      }
      return val;
    },
    z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW"]),
  ),
  description: z.string(),
  impact: z.string(),
  evidence: z.string(),
  endpoint: z.string(),
  pocPath: z.string(),
  remediation: z.string(),
  references: z.string().optional(),
  toolCallDescription: z.string().optional(), // Optional for backward compatibility
  cwes: z.array(ValidatedCweEntrySchema.or(CweEntrySchema)).optional(),
  rootCauseGroup: z.string().optional(),
  relatedFindings: z.array(z.string()).optional(),
  /** True for the single lead finding of a root-cause group (the one that should anchor the consolidated write-up). */
  rootCauseLead: z.boolean().optional(),
  evidenceFiles: z.array(EvidenceFileEntrySchema).optional(),
  attackPath: AttackPathSchema.optional(),
  /** Selected assessment target the agent attributes the finding to. */
  targetId: z.string().optional(),
  /**
   * Session credential IDs used to prove the finding. Empty means the POC
   * was unauthenticated. Defaults to [] so findings documented before
   * provenance still parse. New writes always include the field.
   */
  credentialIds: z.array(z.string()).default([]),
});

// Parse output always has credentialIds ([] default). The TS type keeps the
// field optional so Console can still construct prior-finding objects until
// it persists provenance — otherwise Apex console-typecheck fails against
// current Console.
export type Finding = Omit<
  z.infer<typeof ApexFindingObject>,
  "credentialIds"
> & {
  credentialIds?: string[];
};

/**
 * Input for the general-purpose OffensiveSecurityAgent harness.
 *
 * The base agent owns tool creation — specific agents just declare
 * which tools they need via `activeTools`.
 *
 * @typeParam TResult - The type returned by `consume()`. Defaults to `void`.
 */
/** Agent operating mode that controls which tools are available. */
export const AgentModeSchema = z.enum(["default", "plan"]);
export type AgentMode = z.infer<typeof AgentModeSchema>;

/** Selects Apex's native finding judge or a caller-owned evaluation boundary. */
export type FindingPolicy = "native" | "external";

/** Structured authorization envelope for a multi-application System pentest. */
export type SystemPentestScope = {
  systemId: string;
  memberHosts: string[];
};

/** Identifies which streamed event a {@link StreamIdFactory} is minting an id for. */
export type StreamIdFactoryContext =
  | { kind: "message"; stepIndex: number }
  | { kind: "text-part"; stepIndex: number; textPartIndex: number }
  | { kind: "tool-part"; toolCallId: string }
  | { kind: "compaction-part"; stepIndex: number };

/**
 * Mints message/part ids for streamed events. Defaults to random ULIDs
 * ({@link newMessageId}/{@link newPartId}) when unset; a durable runtime injects
 * a factory that derives deterministic, replay-stable ids from the context.
 */
export type StreamIdFactory = (context: StreamIdFactoryContext) => string;

/**
 * The hooks a host injects to control agent execution: tool
 * backends, the sub-agent fan-out seam, model-call middleware/telemetry, the
 * inbound-message transports, and the abort/extra-tools/sandbox escape
 * hatches. Every specialized agent input extends this ONE type instead of
 * re-declaring the fields, so a specialized agent can no longer drop a hook
 * by forgetting to list it in a hand-written constructor.
 */
export interface ToolExecutionCall {
  toolCallId: string;
  toolName: string;
  /** The input the tool runs with, after the SDK validated or repaired it. */
  input?: unknown;
}

export interface ToolExecutionContext {
  run<T>(call: ToolExecutionCall, execute: () => Promise<T>): Promise<T>;
  finish?(call: ToolExecutionCall): Promise<void>;
}

export interface TurnCandidateToolCall {
  toolName: string;
  toolCallId: string;
  input: unknown;
  outcome:
    | { type: "result"; result: unknown }
    | { type: "error"; error: { name: string; message: string } };
}

export type TurnCandidate = {
  completedSteps: number;
  canContinue: boolean;
  /** Cumulative model tool calls, including failed calls, across this consume invocation. */
  toolCallCounts: Record<string, number>;
  batch: {
    /** One-based cumulative model step within this consume invocation. */
    step: number;
    calls: TurnCandidateToolCall[];
  };
} & (
  | (TurnCandidateToolCall & {
      kind: "response" | "tool";
      /** Validated structured data for response; the tool output otherwise. */
      result: unknown;
    })
  | {
      kind: "stop";
      reason: "natural" | "limit";
      finishReason: FinishReason;
      text: string;
    }
);

export type TurnCandidateDecision =
  | { action: "accept"; responseToolCallId?: string }
  | { action: "continue"; messages: ModelMessage[] };

export interface AgentHooks {
  /** Remaining original primary calls, including the upcoming call; auxiliary usage does not consume this budget. */
  remainingPrimarySteps?: () => number;

  /** Awaited after the candidate's model stream, tools and usage settle; never call the agent's drain from this hook. */
  onTurnCandidate?: (
    candidate: TurnCandidate,
  ) => Promise<TurnCandidateDecision>;

  /** External grading omits Apex's finding tool and leaves acceptance to the caller. */
  findingPolicy?: FindingPolicy;

  toolExecutionContext?: ToolExecutionContext;
  /** Defaults to auto; APEX_CODE_MODE can select a process-wide default. */
  toolProtocol?: AgentToolProtocolPreference;
  /** Restrict these active capabilities to direct calls, excluding the exec bridge. */
  directTools?: string[];
  /** Also allow injected tools inside exec; lifecycle contracts always remain direct. */
  nestedTools?: string[];
  onCodeCellComplete?: (result: CodeCellResult) => void;

  /** Opt-in shared backend directory for incremental recon endpoint artifacts. */
  attackSurfaceArtifactsPath?: string;

  /** Execution backends for fs / command / http / browser / inbox. Unset means local execution. */
  backends?: ToolBackends;

  /** Seam through which orchestration tools spawn sub-agents. Unset → the in-process spawner. */
  subagentSpawner?: SubagentSpawner;

  /** The run's inbox, drained between steps. Unset → no inbound messages. */
  inbox?: AgentInbox;

  /** Provider middleware applied only to this agent's model calls. Unset → raw model. */
  languageModelMiddleware?: LanguageModelMiddleware | LanguageModelMiddleware[];

  /** Records physical model attempts for this agent; never inherited by spawned agents. */
  inferenceRecorder?: InferenceRecorder;

  /** Recorded-run durable context authority. Unset → no canonical persistence. */
  contextRecorder?: RunContextRecorder;

  /** Recorded-run tool journal. Unset → tool executes are never wrapped. */
  toolExecutionRecorder?: ToolExecutionRecorder;

  /** Per-run usage recorder. Unset → the process-global usage callback fires as today. */
  usageRecorder?: UsageRecorder;

  /** Factory for streamed message/part ids. Unset → random ULIDs, unchanged. */
  streamIdFactory?: StreamIdFactory;

  /** A continued run's earlier events, replayed through its trackers' live handlers; a compaction of its messages does not touch them. */
  recordedEvents?: RecordedEvent[];

  /** Transport for inbound SMS reads. Unset → the Console agent API over HTTP. */
  smsInbox?: SmsInbox;

  /** Supplies an adapter for a `pensar-managed` inbox. Unset → the config-driven factory. */
  emailAdapterFor?: EmailAdapterResolver;

  /** Reads the run's callback domain; forwarded into the ToolContext like `emailAdapterFor`. */
  callbacks?: CallbackBackend;

  /** AbortSignal to cancel the agent mid-run. */
  abortSignal?: AbortSignal;

  /** Additional tools merged on top of the built-in toolset. */
  extraTools?: ToolSet;

  /** Tools from external systems, inherited by spawned agents. Unset → no connector tools. */
  connectorTools?: ConnectorToolProvider;

  /** When set, tools route execution through this sandbox instead of running locally. */
  sandbox?: UnifiedSandbox;
}

export type OffensiveSecurityAgentInput<TResult = void> = AgentHooks & {
  attackSurfaceArtifactsPath?: string;
  /** System prompt defining agent persona and behavior. Defaults to BASE_SYSTEM_PROMPT when omitted. */
  system?: string;

  /** Initial user prompt that kicks off the agent */
  prompt: string;

  /** AI model identifier */
  model: AIModel;
  /** Model the run moves to, for the rest of the run, when `model` stays rate limited or overloaded; inherited by spawned agents. */
  fallbackModel?: AIModel;

  /**
   * Operating mode that controls which tools are available.
   *
   * - `"default"` — all tools in `activeTools` are available (default)
   * - `"plan"` — only read-only / non-mutating tools are available
   *
   * When set to `"plan"`, the agent's `activeTools` are intersected with
   * {@link PLAN_MODE_TOOL_NAMES} so that mutation tools (create_file,
   * update_file, document_vulnerability, document_app,
   * document_endpoint) are excluded.
   *
   * @default "default"
   */
  mode?: AgentMode;
  /** Opts into the general agent harness's compaction and step-cap handling. */
  harness?: AgentHarness;

  /** Session providing paths for findings, POCs, logs, etc. */
  session: SessionInfo;

  /**
   * Explicit working directory for this agent instance. Overrides
   * `session.config.agentCwd`; defaults to `session.rootPath`. Drives command
   * cwd and relative-path resolution for tools that have no
   * {@link OffensiveSecurityAgentInput.fileWorkspaceRoot}.
   */
  agentCwd?: string;

  /**
   * Root that scopes this agent's native file tools when resolving relative
   * paths and enforcing confinement. File-tool scoping only — command cwd and
   * shell/OS permissions are not restricted by this value.
   */
  fileWorkspaceRoot?: string;

  /** The target URL / host — passed to browser tools for context */
  target?: string;

  /**
   * gRPC context when the target is a gRPC method rather than an HTTP
   * endpoint. Forwarded into the {@link ToolContext} so `spawn_pentest_agent`
   * can hand it down to spawned workers.
   */
  grpc?: GrpcPentestContext;

  /** Structured multi-application scope forwarded to pentest workers. */
  systemScope?: SystemPentestScope;

  /** How deep this agent is below its root; unset for a root. */
  subagentDepth?: SubagentDepth;

  /**
   * Which tools the agent is allowed to use.
   *
   * Accepts both built-in tool names and custom tool names (from `extraTools`).
   * This array controls which tools the model can see and invoke
   * (maps to the AI SDK `activeTools`).
   */
  activeTools: (ToolName | (string & {}))[];

  /**
   * Additional tools to merge into the toolset.
   *
   * Use this to inject agent-specific tools (e.g. a structured response
   * tool) without modifying the shared tool registry. These are merged
   * on top of the built-in tools created by `createAllTools`.
   */
  extraTools?: ToolSet;

  /** Existing conversation history (for resumption / multi-turn) */
  messages?: Array<ModelMessage>;

  /** With `messages`: the system prompt the run was first sent, used as is instead of building one. */
  systemPrompt?: string;

  /** With `systemPrompt`: the `traceSystem` its run first emitted, so the trace stays free of run-specific sections. */
  traceSystemPrompt?: string;

  /** Caller-supplied context for this run, rendered once in the system prompt; never passed to children. */
  suppliedContext?: SuppliedContext;

  /** Condition(s) under which the agent should stop */
  stopWhen?:
    | StopCondition<NoInfer<ToolSet>>
    | StopCondition<NoInfer<ToolSet>>[];

  /** Strategy for selecting which tool to call */
  toolChoice?: ToolChoice<ToolSet>;

  /** Callback fired after each agent step completes */
  onStepFinish?: StreamResponseOpts["onStepFinish"];

  /** Provider middleware applied only to this agent's model calls. Unset → raw model. */
  languageModelMiddleware?: LanguageModelMiddleware | LanguageModelMiddleware[];

  /** Per-run usage recorder. Unset → the process-global usage callback fires as today. */
  usageRecorder?: UsageRecorder;

  /** Factory for streamed message/part ids. Unset → random ULIDs, unchanged. */
  streamIdFactory?: StreamIdFactory;

  /** Callback fired when the entire stream finishes */
  onFinish?: StreamTextOnFinishCallback<ToolSet>;

  /** Called when Anthropic cache metrics are present in a step's providerMetadata */
  onCacheMetrics?: (metrics: CacheMetrics) => void;

  /**
   * Forward usage callbacks through tools that spawn agents. Enable only when
   * the caller does not already account for subagents from trace events.
   */
  forwardUsageCallbacksToSpawnedAgents?: boolean;

  /** AbortSignal to cancel the agent mid-run */
  abortSignal?: AbortSignal;

  /** Per-provider API key overrides */
  authConfig?: AIAuthConfig;

  /**
   * When set, tools like execute_command / http_request / document_vulnerability
   * route execution through this sandbox instead of running locally.
   */
  sandbox?: UnifiedSandbox;

  /**
   * Execution backends for fs / command / http / browser / inbox, forwarded into the
   * {@link ToolContext}. Unset means local execution; a durable runtime injects
   * sandbox-backed implementations.
   */
  backends?: ToolBackends;

  /**
   * Seam through which orchestration tools spawn sub-agents. Forwarded into the
   * {@link ToolContext}; unset → tools use the in-process spawner.
   */
  subagentSpawner?: SubagentSpawner;

  /** Agents this one may spawn by name with `spawn_agent`; empty or unset → no `spawn_agent`. */
  spawnableAgents?: readonly AnyAgentConfig[];

  /** Cap on live background children, from the owning config's `limits.subagentConcurrency`. */
  subagentConcurrency?: number;

  /**
   * Transport for inbound SMS reads. Forwarded into the {@link ToolContext};
   * unset → the Console agent API over HTTP, which needs sandbox dispatch.
   */
  smsInbox?: SmsInbox;

  /**
   * Supplies an adapter for a `pensar-managed` inbox, forwarded into the
   * ToolContext. Unset → the config-driven factory, which rejects that provider.
   */
  emailAdapterFor?: EmailAdapterResolver;

  /** Reads the run's callback domain; forwarded into the ToolContext like `emailAdapterFor`. */
  callbacks?: CallbackBackend;

  /**
   * Shared findings registry for cross-agent dedup.
   * When present, `document_vulnerability` checks for duplicates before writing.
   */
  findingsRegistry?: FindingsRegistry;

  /** Collects titles of findings documented by this agent and its spawned workers. */
  documentedFindingTitles?: Set<string>;

  /**
   * Shared attack surface registry for cross-agent asset dedup.
   * When present, `document_endpoint` checks for duplicates before writing.
   */
  attackSurfaceRegistry?: AttackSurfaceRegistry;

  /**
   * In-memory credential store. When present, tools resolve credential
   * IDs to secrets at execution time and prompt builders emit only
   * safe {@link CredentialReference} metadata — the agent never sees
   * raw passwords, tokens, or API keys.
   */
  credentialManager?: CredentialManager;

  /** The run's credentials as secret-free references, for a host that keeps credentials out of the session; spawned children inherit them. */
  credentialReferences?: CredentialReference[];

  /**
   * Called after the stream is fully consumed to produce a typed result.
   *
   * Receives the completed `StreamTextResult` — at this point all lazy
   * properties (`.steps`, `.text`, `.response`, etc.) are resolved.
   * When the response tool executes, the optional second argument is its
   * schema-validated result. It is absent if no response was submitted.
   *
   * If omitted, `consume()` returns `void`.
   */
  resolveResult?: (
    streamResult: StreamTextResult<ToolSet, never>,
    validatedResponse?: unknown,
  ) => TResult | Promise<TResult>;

  /** The subagent ID if this agent is a subagent */
  subagentId?: string;

  /** Display label for the OTel span name / `gen_ai.agent.name`. */
  subagentName?: string;

  /**
   * Override the auto-computed task directory. When set, takes precedence
   * over the directory derived from `subagentId`. Use this when a plan
   * agent needs to write tasks to the execution agent's task directory.
   */
  tasksDir?: string;

  /**
   * Override for plan file scoping. When set, write_plan uses this ID
   * instead of `subagentId` to derive the plan file path, allowing
   * plan agents to write plans scoped to their corresponding execution agent.
   */
  planSubagentId?: string;

  /**
   * Event bus for streaming agent output.
   *
   * When provided, the agent emits all streaming events (text deltas,
   * tool calls, tool results, errors) on this bus. Multiple consumers
   * can subscribe independently — TUI, DB persistence, metrics, etc.
   *
   * The bus is also passed through to tools so orchestration tools
   * (run_attack_surface, spawn_pentest_swarm) can emit subagent events
   * on the same bus.
   *
   * When omitted, a fresh bus is created internally — callers can access
   * it via `agent.eventBus` after construction.
   */
  eventBus?: AgentEventBus;

  /**
   * Zod schema for structured output via the `response` tool.
   *
   * When provided, the base class automatically:
   * 1. Creates and injects a `response` tool with this schema
   * 2. Merges `hasToolCall("response")` into the stop conditions
   * 3. Defaults `resolveResult` to return the captured structured data
   *
   * Specialized agents just set this and include `"response"` in
   * `activeTools` to get typed structured output from `consume()`.
   */
  responseSchema?: z.ZodSchema;
  /** Semantic validation runs in the tool so the original agent can correct its response. */
  validateResponse?: ResponseValidator;
  /** Allow two in-context corrections when the model ends without a result. */
  recoverIncompleteResponse?: boolean;
  /** Show each tool result's toolCallId to the model so the response can cite calls; tools run directly. */
  citesToolCalls?: boolean;
  /** Tools besides `response` whose accepted call ends the run; refused like `response` while messages are queued or background children run. */
  runEndingTools?: readonly string[];

  /**
   * Skills registry for on-demand skill loading.
   * When provided, read_skill is available.
   */
  skillsRegistry?: SkillsRegistry;

  /**
   * Runtime-only prompt-injection library. Raw payloads are resolved inside
   * trusted tool execution paths, not in prompts or model-visible messages.
   */
  promptInjectionLibrary?: PromptInjectionLibrary;

  /**
   * Local filesystem path for a prompt-injection payload library. Falls back
   * to PENSAR_PROMPT_INJECTION_LIBRARY / APEX_PROMPT_INJECTION_LIBRARY.
   */
  promptInjectionLibrarySource?: string;

  /**
   * When provided, each tool call is gated through the approval gate.
   * The gate will pause execution until the operator approves or denies
   * the call (when `requireApproval` is enabled on the gate).
   */
  approvalGate?: ApprovalGate;

  /**
   * Directory where `messages.json` is persisted after each step.
   * Defaults to `session.rootPath`.
   */
  messagesDir?: string;

  /**
   * Mutable handle the agent populates so the caller can cancel the
   * currently running shell command without killing the agent.
   */
  commandCancelHandle?: CommandCancelHandle;

  /**
   * Environment variables to inject into the agent's per-command executor.
   * Each key-value pair is set in every invocation's process environment,
   * so they're available to every `execute_command` call. Scoped to this
   * agent instance — other agents on the same machine never see them.
   */
  environmentVariables?: Record<string, string>;

  /** Secret values to scrub from execute_command output. Forwarded into the {@link ToolContext}. */
  secretValues?: string[];

  /** Enable extended thinking (reasoning) for supported models. */
  enableThinking?: boolean;

  /** Adaptive-thinking effort hint (Anthropic Opus/Sonnet 4.6+); ignored elsewhere. */
  thinkingEffort?: ThinkingEffort | null;

  /** OpenAI reasoning effort for GPT/o-series reasoning models. */
  openAIReasoningEffort?: OpenAIReasoningEffort | null;
  reasoning?: ReasoningSetting;

  /**
   * Whitebox attack surface flag forwarded into the {@link ToolContext} for
   * orchestrator-driven pentests. Defaults to `true` when undefined.
   */
  surfaceIntegrationEnabled?: boolean;

  /**
   * Project-level threat model content (e.g. from `.pensar/threat_model.md`).
   * Forwarded into the {@link ToolContext} so tools that spawn dedicated
   * per-endpoint threat-model sub-agents can include this as additional
   * grounding context.
   */
  projectThreatModel?: string;

  /**
   * Pre-constructed Playwright MCP browser session to use for this agent
   * instead of constructing a fresh one. `spawn_pentest_agent` passes the
   * orchestrator's own live session, so the worker shares its cookies,
   * storage and pages, and whatever the worker changes stays in that
   * browser. Whoever supplied the session owns its disconnect.
   */
  browserSession?: PlaywrightMcpSession;

  /**
   * X display (e.g. `":11"`) for this agent's browser. Overrides
   * `process.env.DISPLAY` for the session this agent constructs, so several
   * headed agents in one process (concurrent per-endpoint pentests) each run
   * on their own virtual desktop. Ignored when `browserSession` is supplied
   * (that session already owns its display). Omit to fall back to the
   * process-wide `DISPLAY`.
   */
  display?: string;

  /**
   * Browser engine for the session this agent constructs. Chrome is required
   * for Sign in with Google; Camoufox is the default. Ignored when
   * `browserSession` is supplied.
   */
  browserEngine?: BrowserEngine;
};

/**
 * Mutable handle for cancelling the running shell command.
 * The agent populates `cancel` at construction time; the caller invokes it.
 */
export type CommandCancelHandle = {
  cancel: () => boolean;
  cancelBackground?: (jobId: string) => Promise<void>;
};

/**
 * Shared input fields for all specialized agents.
 *
 * Specialized agent input interfaces should extend this to inherit
 * the common harness fields, then add only their agent-specific ones.
 *
 * Extends {@link AgentHooks} rather than re-declaring `backends` /
 * `subagentSpawner` / `languageModelMiddleware` / `usageRecorder` /
 * `streamIdFactory` / `smsInbox` / `emailAdapterFor` / `abortSignal` /
 * `extraTools` / `sandbox` — that was the drop bug: a
 * hand-rolled copy of this list silently omitted a field, and every hook
 * lived past the constructor that forgot to forward it.
 */
export interface SpecializedAgentInput extends AgentHooks {
  /** AI model to drive the agent */
  model: AIModel;
  fallbackModel?: AIModel;

  /** Session providing paths for findings, POCs, logs, etc. */
  session: SessionInfo;

  /** Optional per-provider API key overrides */
  authConfig?: AIAuthConfig;

  /** Existing conversation history for resumption */
  messages?: Array<ModelMessage>;

  /** With `messages`: the system prompt the run was first sent, used as is instead of building one. */
  systemPrompt?: string;

  /** With `systemPrompt`: the `traceSystem` its run first emitted, so the trace stays free of run-specific sections. */
  traceSystemPrompt?: string;

  /** Caller-supplied context for this run, rendered once in the system prompt; never passed to children. */
  suppliedContext?: SuppliedContext;

  /** Callback fired after each agent step */
  onStepFinish?: StreamResponseOpts["onStepFinish"];

  /** Called when Anthropic cache metrics are present in a step's providerMetadata */
  onCacheMetrics?: (metrics: CacheMetrics) => void;

  /** Event bus for streaming agent output */
  eventBus?: AgentEventBus;

  /**
   * When set, stream chunks emitted during {@link OffensiveSecurityAgent.consume}
   * are tagged with this id on the event bus (for multi-agent UIs).
   */
  subagentId?: string;

  /** Display label forwarded to {@link OffensiveSecurityAgentInput} for span names. */
  subagentName?: string;

  /** Shared findings registry for cross-agent dedup */
  findingsRegistry?: FindingsRegistry;

  /** Shared attack surface registry for cross-agent asset dedup */
  attackSurfaceRegistry?: AttackSurfaceRegistry;

  /** In-memory credential store for secret-free agent prompts */
  credentialManager?: CredentialManager;

  /** The run's credentials as secret-free references, for a host that keeps credentials out of the session; spawned children inherit them. */
  credentialReferences?: CredentialReference[];

  /** Override the default stop condition */
  stopWhen?: StopCondition<ToolSet>;

  /**
   * Environment variables to inject into the agent's per-command executor.
   * Forwarded to the underlying {@link OffensiveSecurityAgentInput}.
   */
  environmentVariables?: Record<string, string>;

  /** Secret values to scrub from execute_command output. Forwarded into the {@link ToolContext}. */
  secretValues?: string[];

  /** Enable extended thinking (reasoning) for supported models. */
  enableThinking?: boolean;

  /** Adaptive-thinking effort hint (Anthropic Opus/Sonnet 4.6+); ignored elsewhere. */
  thinkingEffort?: ThinkingEffort | null;

  /** OpenAI reasoning effort for GPT/o-series reasoning models. */
  openAIReasoningEffort?: OpenAIReasoningEffort | null;
  reasoning?: ReasoningSetting;

  /**
   * Whitebox attack surface flag forwarded into the {@link ToolContext} for
   * orchestrator-driven pentests. Defaults to `true` when undefined.
   */
  surfaceIntegrationEnabled?: boolean;

  /**
   * Project-level threat model content. Forwarded into {@link ToolContext}
   * so per-endpoint threat-model sub-agents can incorporate it as grounding.
   */
  projectThreatModel?: string;

  /**
   * Pre-constructed Playwright MCP browser session for this sub-agent —
   * typically the orchestrator's own live session, passed by
   * `spawn_pentest_agent` so the worker shares its cookies, storage and
   * pages. Forwarded to the underlying
   * {@link OffensiveSecurityAgentInput}.
   */
  browserSession?: PlaywrightMcpSession;

  /**
   * X display (e.g. `":11"`) for this agent's browser, forwarded to the
   * underlying {@link OffensiveSecurityAgentInput} so concurrent per-endpoint
   * pentests can each run headed on their own virtual desktop.
   */
  display?: string;

  /**
   * Browser engine forwarded to {@link OffensiveSecurityAgentInput}. Chrome
   * when any session credential is Sign in with Google; Camoufox otherwise.
   */
  browserEngine?: BrowserEngine;

  /** Target URL/host forwarded to {@link OffensiveSecurityAgentInput}. */
  target?: string;

  /** gRPC context forwarded to {@link OffensiveSecurityAgentInput}. */
  grpc?: GrpcPentestContext;

  /** Explicit working directory forwarded to {@link OffensiveSecurityAgentInput}. */
  agentCwd?: string;

  /** File-tool workspace root forwarded to {@link OffensiveSecurityAgentInput}. */
  fileWorkspaceRoot?: string;

  /** Structured multi-application scope forwarded to {@link OffensiveSecurityAgentInput}. */
  systemScope?: SystemPentestScope;

  /** How deep this agent is below its root, forwarded to {@link OffensiveSecurityAgentInput}; unset for a root. */
  subagentDepth?: SubagentDepth;

  /** Skills the host lets this agent read with read_skill, forwarded to {@link OffensiveSecurityAgentInput}. */
  skillsRegistry?: SkillsRegistry;

  /** Harness operating mode forwarded to {@link OffensiveSecurityAgentInput}. */
  mode?: AgentMode;

  /** Children spawnable by name, forwarded to {@link OffensiveSecurityAgentInput}. */
  spawnableAgents?: readonly AnyAgentConfig[];

  /** Cap on live background children, from the owning config's `limits.subagentConcurrency`. */
  subagentConcurrency?: number;
}

/**
 * Input for the `OffensiveSecurityAgent.create()` async factory.
 *
 * Identical to {@link OffensiveSecurityAgentInput} except `session` is
 * optional. When omitted, the factory creates a new session automatically
 * using the remaining fields.
 *
 * Pass an existing `session` to reuse one (e.g. from the console API or
 * when spawning subagents).
 */
export type CreateAgentInput<TResult = void> = Omit<
  OffensiveSecurityAgentInput<TResult>,
  "session" | "system"
> & {
  /** Existing session to reuse. When omitted a new one is created. */
  session?: SessionInfo;
  /** Session config used when auto-creating a session (ignored when `session` is provided). */
  sessionConfig?: SessionConfig;
  /** System prompt override. When omitted, BASE_SYSTEM_PROMPT is used. The session workspace section is always appended. */
  system?: string;
  /** Called when the async AI name generation resolves with a name. */
  onNameGenerated?: (name: string) => void;
};
