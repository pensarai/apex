import type {
  LanguageModelMiddleware,
  StreamTextOnStepFinishCallback,
  ToolSet,
} from "ai";
import type {
  AgentToolProtocolPreference,
  AIAuthConfig,
  AIModel,
  CacheMetrics,
  OpenAIReasoningEffort,
  ReasoningSetting,
  ThinkingEffort,
  UsageRecorder,
} from "../ai";
import type { GrpcPentestContext } from "../attack-surface/grpcSchema";
import type { CredentialManager, CredentialReference } from "../credentials";
import type { AgentEventBus } from "../eventBus";
import type { AttackSurfaceRegistry } from "../findings/attackSurfaceRegistry";
import type { FindingsRegistry } from "../findings/registry";
import type { AgentInbox } from "../harness/inbox";
import type { SubagentDepth } from "../harness/subagentDepth";
import type { SubagentSpawner } from "../harness/subagentSpawner";
import type { StepTraceWriter } from "../harness/trace";
import type {
  AgentHooks,
  FindingPolicy,
  StreamIdFactory,
  SystemPentestScope,
} from "../harness/types";
import type { JournalParticipant, TaskJournalStore } from "../journal";
import type { PromptInjectionLibrary } from "../prompt-injections";
import type { AnyAgentConfig } from "../registry/agentConfig";
import type { SessionInfo } from "../session";
import type { SkillsRegistry } from "../skills/registry";
import type { CallbackBackend, ToolBackends } from "./backends/types";
import type { BackgroundJobs } from "./backgroundJobs";
import type { CallbackListenerRegistry } from "./callbackListener";
import type { EmailAdapterResolver } from "./email/adapters";
import type { PerCommandShell } from "./perCommandShell";
import type { PlaywrightMcpSession } from "./playwrightMcp";
import type { UnifiedSandbox } from "./sandbox";
import type { SmsInbox } from "./smsInbox";

/**
 * Shared context passed to every tool factory.
 *
 * Each tool receives what it needs from here — session paths,
 * abort signal, etc. — so individual tool files never import
 * session or agent internals directly.
 */
export type ToolContext = {
  backgroundJobs?: BackgroundJobs;
  /** The run's inbox. Unset when the run cannot receive messages. */
  inbox?: AgentInbox;
  findingPolicy?: FindingPolicy;
  attackSurfaceArtifactsPath?: string;

  /** Session providing paths for findings, POCs, logs, scratchpad, etc. */
  session: SessionInfo;

  /** The agent's operational working directory. Defaults to session.rootPath. */
  agentCwd: string;

  /**
   * Root that scopes this agent's native file tools (read_file, list_files,
   * glob, grep, create_file, update_file, delete_file, apply_patch) when they
   * resolve relative paths and enforce confinement. Only file-tool path
   * resolution is affected — command cwd and shell/OS permissions are NOT
   * restricted by this value.
   */
  fileWorkspaceRoot?: string;

  /** The target URL / host — needed by browser tools for context */
  target?: string;

  /**
   * gRPC context when the owning agent's target is a gRPC method. Set on a
   * pentest orchestrator so `spawn_pentest_agent` forwards it to workers,
   * which then run the gRPC test battery instead of HTTP-style tests.
   */
  grpc?: GrpcPentestContext;

  /** Structured multi-application scope inherited by spawned pentest workers. */
  systemScope?: SystemPentestScope;

  /** How deep this agent is below its root; `spawn_agent` gives children the next level. */
  subagentDepth?: SubagentDepth;

  /** Signal to cancel in-flight operations */
  abortSignal?: AbortSignal;

  /**
   * Execution backends for fs / command / http / browser / inbox. Unset means
   * local execution; hosts inject sandbox-backed implementations.
   */
  backends?: ToolBackends;

  /** AI model — needed by tools that delegate to sub-agents */
  model?: AIModel;
  toolProtocol?: AgentToolProtocolPreference;
  /** Effective tool roster inherited by scoped recon workers. */
  activeToolNames?: readonly string[];

  /** Per-provider API key overrides — needed by tools that spawn sub-agents */
  authConfig?: AIAuthConfig;

  /** Event bus for streaming agent output and subagent lifecycle events */
  eventBus?: AgentEventBus;

  /** Usage callbacks forwarded to sub-agents spawned by tools. */
  onStepFinish?: StreamTextOnStepFinishCallback<ToolSet>;
  onCacheMetrics?: (metrics: CacheMetrics) => void;

  /**
   * When set, tools like execute_command / http_request / document_vulnerability
   * route execution through this sandbox instead of running locally.
   */
  sandbox?: UnifiedSandbox;

  /**
   * Shared findings registry for cross-agent dedup.
   * When present, `document_vulnerability` checks for duplicates before writing.
   */
  findingsRegistry?: FindingsRegistry;

  /**
   * Titles of findings this run has documented, including those returned by
   * spawned workers. The pentest response validator reads it to check that a
   * `vulnerable` objective cites a real finding.
   */
  documentedFindingTitles?: Set<string>;

  /**
   * Shared attack surface registry for cross-agent asset dedup.
   * When present, `document_endpoint` checks for duplicates before writing.
   */
  attackSurfaceRegistry?: AttackSurfaceRegistry;

  /**
   * In-memory credential store. When present, tools can resolve
   * credential IDs to full secrets without the agent ever seeing them.
   */
  credentialManager?: CredentialManager;

  /** The run's credentials as secret-free references; forwarded to spawned children. */
  credentialReferences?: CredentialReference[];

  /** Secret values injected into the shell env; scrubbed from execute_command output. */
  secretValues?: string[];

  /**
   * Shell env this agent runs with. Tools that spawn a sub-agent forward it so
   * the child's shell resolves the same variables (credential secrets among
   * them) as the parent's.
   */
  environmentVariables?: Record<string, string>;

  /**
   * Per-command executor: every invocation runs in a fresh process group
   * with this agent's working directory and configured environment. Nothing
   * carries across calls. Only used in local (non-sandbox) mode.
   */
  commandShell?: PerCommandShell;

  /**
   * Skills registry for on-demand skill loading.
   * When present, read_skill is available.
   */
  skillsRegistry?: SkillsRegistry;

  /**
   * Runtime-only prompt-injection payload resolver. Agents receive safe
   * metadata and IDs; tools resolve raw payloads only during execution.
   */
  promptInjectionLibrary?: PromptInjectionLibrary;

  /**
   * Local filesystem path for a prompt-injection payload library. When set,
   * tools load safe metadata and runtime payloads from this source instead of
   * shipping payloads inside Apex.
   */
  promptInjectionLibrarySource?: string;

  /**
   * Step trace writer for appending records to trace.jsonl.
   * When present, checkpoint_state tool is available.
   */
  traceWriter?: StepTraceWriter;

  /**
   * Per-agent task directory for structured task decomposition.
   * When present, task tools (create_task, update_task, list_tasks) are available.
   * Set to `{session.rootPath}/subagents/{subagentId}-tasks/` for subagents.
   * Only populated when `SessionConfig.taskDriven` is enabled.
   */
  tasksDir?: string;

  /**
   * Opt-in shared task journal capability supplied by the host.
   * When present, task journal tools are registered and bound to this run and
   * caller identity so agents cannot forge participant or run scope.
   */
  taskJournal?: {
    store: TaskJournalStore;
    runId: string;
    caller: JournalParticipant;
  };

  /** Enable extended thinking for sub-agents spawned by orchestration tools. */
  enableThinking?: boolean;

  /** Adaptive-thinking effort hint for spawned sub-agents (Anthropic 4.6+). */
  thinkingEffort?: ThinkingEffort | null;

  /** OpenAI reasoning effort for GPT/o-series sub-agents. */
  openAIReasoningEffort?: OpenAIReasoningEffort | null;
  reasoning?: ReasoningSetting;

  /**
   * Whitebox attack surface flag. Forwarded into `runPentestWorkflow` so the
   * orchestrator-driven pentest path honors the user's config / env override.
   * Defaults to `true` when undefined.
   */
  surfaceIntegrationEnabled?: boolean;

  /**
   * Project-level threat model content (e.g. from `.pensar/threat_model.md`).
   * Passed to spawned per-endpoint threat-model sub-agents as additional
   * context so they can incorporate deployment details, compliance
   * requirements, or known concerns when analyzing each endpoint.
   */
  projectThreatModel?: string;

  /**
   * Override for plan file scoping. When set, write_plan uses this ID
   * instead of `subagentId` to derive the plan file path, allowing
   * plan agents to write plans scoped to their corresponding execution agent.
   */
  planSubagentId?: string;

  /** Owner subagent id — emitted as `parentSubagentId` on lifecycle events. */
  subagentId?: string;

  /**
   * Playwright MCP browser session for this agent's browser tools.
   *
   * When set, `createBrowserToolset` wires its browser tools through this
   * pre-constructed session instead of spinning up its own MCP
   * child-process / Chromium. This is how `spawn_pentest_agent` hands a
   * worker the orchestrator's own live session: the worker is signed in
   * wherever the orchestrator is, and its navigations, cookies and storage
   * writes stay in that browser for the orchestrator and later workers.
   *
   * Lifecycle: when this field is set externally, the supplier owns
   * disconnect. When unset, `createBrowserToolset` constructs
   * its own session and wires `abortSignal` to disconnect.
   */
  browserSession?: PlaywrightMcpSession;

  /**
   * X display (e.g. `":11"`) the owning agent's browser runs on. Spawn tools
   * pass it to worker sessions so a spawned worker's browser shares the same
   * virtual desktop instead of falling back to the process-wide `DISPLAY`.
   */
  display?: string;

  /**
   * Seam through which orchestration tools spawn sub-agents. Resolved once when
   * the agent builds its tools (`OffensiveSecurityAgentInput.subagentSpawner` ??
   * the in-process spawner), so it is always present here and tools never
   * re-default it; a durable runtime injects one that spawns child workflows
   * instead. The durable hooks below are inherited by every child the
   * spawner constructs.
   */
  subagentSpawner: SubagentSpawner;

  /** Agents `spawn_agent` may run, from the owning agent's config `agents` list. */
  spawnableAgents?: readonly AnyAgentConfig[];

  /** Cap on this agent's live background children. Unset → the spawn tool's default. */
  subagentConcurrency?: number;

  /**
   * Callback listeners started by this agent's callback helper tools.
   * The owning agent drains it on run finalization (and after abort), so
   * listener cleanup stays possible once the run abort signal has fired.
   * Unset → the callback helper tools refuse to start (ownership-tracked
   * cleanup is required).
   */
  callbackListeners?: CallbackListenerRegistry;

  /**
   * Transport for inbound SMS reads. Unset → the Console agent API over HTTP,
   * which needs sandbox dispatch; a host with direct database access injects
   * one that reads in-process.
   */
  smsInbox?: SmsInbox;

  /**
   * Supplies an adapter for an inbox with no transport of its own (a
   * `pensar-managed` inbox). Unset → the config-driven factory.
   */
  emailAdapterFor?: EmailAdapterResolver;

  /** Host-supplied run callback domain reader; local backends expose it as `backends.callbacks`. */
  callbacks?: CallbackBackend;

  toolExecutionContext?: AgentHooks["toolExecutionContext"];

  /** Provider middleware inherited by spawned children. Unset → raw model. */
  languageModelMiddleware?: LanguageModelMiddleware | LanguageModelMiddleware[];

  /** Usage recorder inherited by spawned children. Unset → process-global callback. */
  usageRecorder?: UsageRecorder;

  /** Streamed-id factory inherited by spawned children. Unset → random ULIDs. */
  streamIdFactory?: StreamIdFactory;

  /** Connector tools inherited by spawned children. Unset → none. */
  connectorTools?: AgentHooks["connectorTools"];
};
