import { AsyncLocalStorage } from "node:async_hooks";
import { existsSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { SpanStatusCode } from "@opentelemetry/api";
import type {
  ModelMessage,
  StopCondition,
  StreamTextResult,
  TextStreamPart,
  ToolSet,
} from "ai";
import { InvalidToolInputError } from "ai";
import {
  type ContextCompaction,
  normalizeStepUsage,
  resolveModelRuntimeProfile,
  streamResponse,
} from "../ai";
import {
  buildCodeModeInstructions,
  CanonicalCapabilityInvoker,
  CodeModeRuntime,
  createCodeModeTools,
  resolveCodeModeToolPresentation,
} from "../code-mode";
import { usesBasetenEndpoint } from "../config/baseten";
import { buildConnectorTools, type ConnectorTools } from "../connectors";
import { AgentEventBus, type StreamIdContext } from "../eventBus";
import { newMessageId, newPartId } from "../id/id";
import { createLogger } from "../logger/structured";
import {
  getApexTracer,
  registerActiveRootSpan,
  shouldRecordAiPayloads,
  unregisterActiveRootSpan,
  withSubagentSessionBaggage,
} from "../observability";
import { prepareOllamaModel } from "../ollama";
import type { ApprovalGate } from "../operator";
import { ApprovalDeniedError } from "../operator";
import type { RunContextRecorder } from "../runtime/runContext";
import { create as createSession, type SessionInfo } from "../session";
import { loadSessionEvents } from "../session/persistence";
import {
  ASK_USER_QUESTIONS_TOOL_NAME,
  BackgroundJobs,
  CallbackListenerRegistry,
  createResponseTool,
  createToolsForNames,
  EMAIL_TOOL_NAMES_ACTIVE,
  PerCommandShell,
  PLAN_MODE_TOOL_NAMES,
  PlaywrightMcpSession,
  REPORT_ERROR_TOOL_NAME,
  RESPONSE_TOOL_NAME,
  resolveBrowserHeaderPolicy,
  SEND_EMAIL_TOOL_NAME,
  SMS_TOOL_NAMES_ACTIVE,
  sessionHasSmsPasswordless,
  WORKSPACE_TOOL_NAMES,
  WORKSPACE_WRITE_TOOL_NAMES,
} from "../tools";
import { isSandboxed } from "../tools/backends";
import { nativeDesktopBrowserHeadless } from "../tools/backends/desktop";
import type { ToolContext } from "../tools/types";
import { scopedLogger } from "../util/lazyLogger";
import { basetenStartup } from "./basetenStartup";
import { createEventToolRecorder } from "./eventToolRecorder";
import { type AgentInbox, type InboundMessage, toModelMessage } from "./inbox";
import { InProcessInbox, registerInbox } from "./inProcessInbox";
import {
  createInterruptedStepFinalizer,
  type FinalizeInterruptedStepInput,
} from "./interruptedStepFinalization";
import { AgentMessageWriter } from "./messagePersistence";
import { createPlanProjection, type PlanProjection } from "./plan";
import { buildBaseSystemPrompt, buildSessionWorkspaceSection } from "./prompt";
import { RECORDED_EVENT_NAMES, type RecordedEvent } from "./recordedEvents";
import { wrapRecordedTools } from "./recordedTools";
import {
  buildBundledAssetsSection,
  buildRuntimeContextSection,
  peekSettledRuntimeFacts,
  probeRuntimeFacts,
  type RuntimeExecutionFacts,
  resolveCommandPlatform,
  UNKNOWN_FACTS,
} from "./runtimeContext";
import { createStepInterrupt } from "./stepInterrupt";
import { responseArgBytes, StreamDiagnostics } from "./streamDiagnostics";
import {
  inProcessSubagentSpawner,
  type LiveChild,
  type SubagentSpawner,
} from "./subagentSpawner";
import {
  parseSuppliedContext,
  suppliedContextReceipt,
  suppliedContextSection,
} from "./suppliedContext";
import { citingToolProtocol, withToolCallIds } from "./toolCallIds";
import { wrapToolExecutionContext } from "./toolExecutionContext";
import { ToolLifecycleTracker } from "./toolLifecycle";
import { StepTraceWriter } from "./trace";
import {
  type AgentMode,
  AgentModeSchema,
  type CreateAgentInput,
  type OffensiveSecurityAgentInput,
  type StreamIdFactory,
  type TurnCandidate,
  type TurnCandidateToolCall,
} from "./types";

function isGenericAbortError(error: unknown): boolean {
  return (
    error instanceof Error &&
    error.name === "AbortError" &&
    error.cause === undefined &&
    /^(?:Aborted|Agent aborted by user|(?:This|The) operation was aborted|The user aborted a request)\.?$/.test(
      error.message,
    )
  );
}

function agentAbortReason(signal: AbortSignal): unknown {
  const reason: unknown = signal.reason;
  return reason === undefined || isGenericAbortError(reason)
    ? new DOMException("Agent aborted by user", "AbortError")
    : reason;
}

const log = scopedLogger(() => createLogger("approval-gate"));

// Opt-in `response` tool lifecycle tracer (RESPONSE_DEBUG=1) for the empty-`{}` / "Tool call did not complete" loop on threat-model sub-agents.
const RESPONSE_DEBUG =
  process.env.RESPONSE_DEBUG === "1" || process.env.RESPONSE_DEBUG === "true";
const rlog = scopedLogger(() => createLogger("response-debug"));
const responseLog = scopedLogger(() => createLogger("structured-response"));
const MAX_RESPONSE_CORRECTIONS = 2;
type ResponseRejection = "schema_rejection" | "validation_rejection";

export type IncompleteStructuredResponse = {
  status: "incomplete";
  reason: ResponseRejection | "missing_response" | "exhausted_correction";
  lastRejection?: ResponseRejection;
  correctionsAttempted: number;
  validationErrors: readonly string[];
};

const mlog = scopedLogger(() => createLogger("inbox"));

const WORKSPACE_TOOL_NAME_SET = new Set<string>(WORKSPACE_TOOL_NAMES);
const WORKSPACE_WRITE_TOOL_NAME_SET = new Set<string>(
  WORKSPACE_WRITE_TOOL_NAMES,
);

// Tools whose presence means backend-probed execution facts can change what
// the agent should attempt: command execution, native file tools, and PoC
// runs. Agents holding none of these skip the runtime probe entirely.
const RUNTIME_CAPABLE_TOOL_NAMES = new Set<string>([
  "execute_command",
  "read_file",
  "list_files",
  "glob",
  "grep",
  "create_file",
  "update_file",
  "delete_file",
  "apply_patch",
  "document_vulnerability",
]);

const WORKSPACE_TARGET_RE = /\b(?:console|workspace)\b/i;
const WORKSPACE_NOUN_RE =
  /\b(?:domains?|apps?|applications?|endpoints?|threat\s+models?|attack\s+surfaces?)\b/i;
const WORKSPACE_READ_REQUEST_RE =
  /(?:\b(?:list|show|find|search|get)\s+(?:(?:me|a|an|the|my|our|all|any|list|of|for|in|within|registered|existing|available|console|workspace|which)\s+){0,8}(?:domains?|apps?|applications?|endpoints?)\b|\b(?:what|which)\s+(?:(?:of|a|an|the|my|our|all|any|are|is|do|does|we|i|have|has|there|registered|existing|available|console|workspace)\s+){0,8}(?:domains?|apps?|applications?|endpoints?)\b)/i;
const WORKSPACE_WRITE_ACTION = String.raw`(?:add|create|register|import|update|edit|change|set|correct|repair|link|unlink|rename|break\s+down)`;
const WORKSPACE_EXPLICIT_WRITE_REQUEST_RE = new RegExp(
  String.raw`(?:^\s*|[.?!;\n]\s*|\b(?:please|kindly)\s+|\b(?:can|could|would|will)\s+you\s+|\b(?:i|we)\s+(?:want|need)\s+(?:you\s+)?to\s+|\bi(?:['’]d| would)\s+like\s+(?:you\s+)?to\s+|\blet['’]s\s+|\bgo\s+ahead\s+and\s+)${WORKSPACE_WRITE_ACTION}\b`,
  "i",
);
const WORKSPACE_NEGATED_WRITE_REQUEST_RE = new RegExp(
  String.raw`\b(?:do\s+not|don't|never|avoid)\b[^.?!;\n]{0,40}\b${WORKSPACE_WRITE_ACTION}\b`,
  "i",
);
const WORKSPACE_CLAUSE_BOUNDARY_RE = new RegExp(
  String.raw`(?:[.!?;]+(?=\s|$)\s*|\n+|\s+(?:but|however)\s+|\s+and\s+(?=(?:(?:do\s+not|don't|never|avoid)\s+)?${WORKSPACE_WRITE_ACTION}\b))`,
  "i",
);
// Sentence delimiters only (never splits `example.com`), so a leading
// capability question can be scoped to the whole sentence before the
// clause-level `and`/`but` split runs.
const WORKSPACE_SENTENCE_BOUNDARY_RE = /(?:[.!?;]+(?=\s|$)\s*|\n+)/;
// Capability/permission questions ("Can I … and create …", "How do I …")
// stay read-only: the interrogative governs every coordinated clause, so the
// clause split must not let a trailing bare write verb pass as an imperative.
// Requests aimed at the agent ("Can you …", "Please …", "I'd like to …") are
// not questions and are handled by WORKSPACE_EXPLICIT_WRITE_REQUEST_RE.
const WORKSPACE_CAPABILITY_QUESTION_RE =
  /^\s*(?:(?:so|and|also|then|ok|okay|well|hey|hi|actually|but)[,\s]+)*(?:is\s+it\s+possible\b|what\s+if\b|how\s+(?:do|can|could|should|would|shall|might)\s+(?:i|we)\b|(?:can|could|should|would|may|will|do|does|did|am|are|is|shall|have|has)\s+(?:i|we)\b)/i;
const WORKSPACE_CREATE_REQUEST_RE =
  /\b(?:add|create|register|import)\s+(?:(?:the|this|that|a|an|my|our|existing|new|current|connected|authenticated|console|workspace|attached|provided)\s+){0,4}(?:domains?|apps?|applications?|endpoints?|threat\s+models?|attack\s+surfaces?)\b/i;
const WORKSPACE_DOMAIN_HOST_WRITE_RE =
  /\b(?:add|create|register|import|link)\s+(?:https?:\/\/)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}(?::\d+)?(?:\/\S*)?\s+(?:to|in|under)\s+(?:(?:the|my|our|connected|authenticated)\s+)?(?:console|workspace)\b/i;
const WORKSPACE_APP_FIELD_UPDATE_RE =
  /\b(?:update|edit|change|set|correct|repair)\s+(?:(?:the|this|that|my|our|existing|current|connected|authenticated|console|workspace)\s+){0,4}(?:apps?|applications?)(?:['’]s)?\s+(?:name|description|type|framework|domain|disallowed\s+actions?)\s+(?:(?:to|as|with|from)\b|[:=])/i;
const WORKSPACE_ENDPOINT_FIELD_UPDATE_RE =
  /\b(?:update|edit|change|set|correct|repair)\s+(?:(?:the|this|that|my|our|existing|current|connected|authenticated|console|workspace)\s+){0,4}endpoints?(?:['’]s)?\s+(?:path|route|url|description|type|transport|location|source(?:\s+location)?|start\s+line|end\s+line|line\s+numbers?|objectives?|authentication(?:\s+requirements?)?|business\s+logic|threat\s+model|parent\s+application)\s+(?:(?:to|as|with|from)\b|[:=])/i;
const WORKSPACE_LINK_CLAUSE_GAP = String.raw`[^.?!;\n]{0,80}`;
const WORKSPACE_APP_RESOURCE = String.raw`\b(?:apps?|applications?)\b`;
const WORKSPACE_DOMAIN_RESOURCE = String.raw`\b(?:domains?|(?:https?:\/\/)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,})\b`;
const WORKSPACE_APP_DOMAIN_LINK_RE = new RegExp(
  String.raw`(?:\blink\b${WORKSPACE_LINK_CLAUSE_GAP}${WORKSPACE_APP_RESOURCE}${WORKSPACE_LINK_CLAUSE_GAP}\bto\b${WORKSPACE_LINK_CLAUSE_GAP}${WORKSPACE_DOMAIN_RESOURCE}|\blink\b${WORKSPACE_LINK_CLAUSE_GAP}${WORKSPACE_DOMAIN_RESOURCE}${WORKSPACE_LINK_CLAUSE_GAP}\bto\b${WORKSPACE_LINK_CLAUSE_GAP}${WORKSPACE_APP_RESOURCE}|\bunlink\b${WORKSPACE_LINK_CLAUSE_GAP}${WORKSPACE_APP_RESOURCE}${WORKSPACE_LINK_CLAUSE_GAP}\bfrom\b${WORKSPACE_LINK_CLAUSE_GAP}${WORKSPACE_DOMAIN_RESOURCE}|\bunlink\b${WORKSPACE_LINK_CLAUSE_GAP}${WORKSPACE_DOMAIN_RESOURCE}${WORKSPACE_LINK_CLAUSE_GAP}\bfrom\b${WORKSPACE_LINK_CLAUSE_GAP}${WORKSPACE_APP_RESOURCE})`,
  "i",
);
const WORKSPACE_APP_RENAME_RE =
  /\brename\s+(?:(?:the|this|that|my|our|existing|current|connected|authenticated|console|workspace)\s+){0,4}(?:apps?|applications?)\b[^.?!;\n]{0,60}\b(?:to|as)\b/i;
const WORKSPACE_BREAK_DOWN_IMPORT_RE =
  /\bbreak\s+down\b[^.?!;\n]{0,100}\b(?:threat\s+models?|attack\s+surfaces?)\b[^.?!;\n]{0,100}\b(?:into|as)\b[^.?!;\n]{0,40}\b(?:apps?|applications?|endpoints?)\b/i;

function hasExplicitWorkspaceWriteRequest(
  prompt: string,
  targetsWorkspace: boolean,
): boolean {
  return prompt.split(WORKSPACE_SENTENCE_BOUNDARY_RE).some((sentence) => {
    // A capability question governs its whole sentence, so its clauses stay
    // read-only even when `and`/`but` splits a bare write verb off the front.
    if (WORKSPACE_CAPABILITY_QUESTION_RE.test(sentence)) return false;

    return sentence.split(WORKSPACE_CLAUSE_BOUNDARY_RE).some((clause) => {
      if (
        !WORKSPACE_EXPLICIT_WRITE_REQUEST_RE.test(clause) ||
        WORKSPACE_NEGATED_WRITE_REQUEST_RE.test(clause)
      ) {
        return false;
      }

      return (
        WORKSPACE_DOMAIN_HOST_WRITE_RE.test(clause) ||
        (targetsWorkspace &&
          (WORKSPACE_CREATE_REQUEST_RE.test(clause) ||
            WORKSPACE_APP_FIELD_UPDATE_RE.test(clause) ||
            WORKSPACE_ENDPOINT_FIELD_UPDATE_RE.test(clause) ||
            WORKSPACE_APP_DOMAIN_LINK_RE.test(clause) ||
            WORKSPACE_APP_RENAME_RE.test(clause) ||
            WORKSPACE_BREAK_DOWN_IMPORT_RE.test(clause)))
      );
    });
  });
}

// ponytail: current-message opt-in avoids persistent workspace capability state.
//
// Read (`list_*`) and write (`create_*` / `update_*`) tools are gated
// separately: recon phrasing (find/search/show/list a domain, app, or endpoint on the "console"/
// "workspace") is common in ordinary Operator pentests, so it must never
// expose mutation tools. Write tools require an explicit mutation request —
// a write verb, a "break down …" import, or a direct tool-name mention.
export function filterWorkspaceToolsForRun(
  activeTools: string[],
  prompt: string,
  hasInteractiveApprovalGate: boolean,
): string[] {
  const gated =
    hasInteractiveApprovalGate && !prompt.trimStart().startsWith("<skill ");

  if (!gated) {
    return activeTools.filter((name) => !WORKSPACE_TOOL_NAME_SET.has(name));
  }

  const targetsWorkspace =
    WORKSPACE_TARGET_RE.test(prompt) && WORKSPACE_NOUN_RE.test(prompt);

  const writeRequested =
    WORKSPACE_WRITE_TOOL_NAMES.some((name) => prompt.includes(name)) ||
    hasExplicitWorkspaceWriteRequest(prompt, targetsWorkspace);

  const readRequested =
    writeRequested ||
    WORKSPACE_TOOL_NAMES.some((name) => prompt.includes(name)) ||
    (targetsWorkspace && WORKSPACE_READ_REQUEST_RE.test(prompt));

  return activeTools.filter((name) => {
    if (WORKSPACE_WRITE_TOOL_NAME_SET.has(name)) return writeRequested;
    if (WORKSPACE_TOOL_NAME_SET.has(name)) return readRequested;
    return true;
  });
}

/**
 * General-purpose offensive security agent harness.
 *
 * The agent **owns tool creation** — all available tools are built from
 * the session context, and specific agents select which ones to activate
 * via the `activeTools` array (passed through to the AI SDK).
 *
 * The stream is created lazily on first consumption (see {@link streamReady}
 * and {@link streamResult}) — after backend-probed runtime facts settle —
 * so the AI SDK telemetry nests under this agent's span — no separate `.run()`.
 *
 * @typeParam TResult - The type returned by {@link consume}. When the input
 *   includes a `resolveResult` function, `consume()` awaits it after the
 *   stream finishes and returns the value. Defaults to `void`.
 *
 * ## Consumption (pick one — stream is single-read)
 *
 * **1. Emit to EventBus via `.consume()` → `TResult`**
 * ```ts
 * const bus = new AgentEventBus();
 * bus.on("text-delta", (e) => process.stdout.write(e.text));
 * bus.on("tool-call-complete", (e) => console.log(`→ ${e.toolName}`));
 * const agent = new OffensiveSecurityAgent({ ..., eventBus: bus });
 * const result = await agent.consume();
 * ```
 *
 * **2. `for await` directly on the agent**
 * ```ts
 * for await (const chunk of agent) { ... }
 * ```
 *
 * **3. Raw stream access**
 * ```ts
 * for await (const chunk of agent.fullStream) { ... }
 * ```
 */
export class OffensiveSecurityAgent<TResult = void> {
  private codeModeRuntime?: CodeModeRuntime;
  /** The real SDK stream result — created exactly once, with backend-probed facts via {@link streamReady} or settled-or-unknown facts via the sync escape hatch. */
  private _streamResult: StreamTextResult<ToolSet, never> | null = null;

  /** Composes the final system prompt, writes the trace init record, and calls `streamResponse`. Invoked at most once; both creation paths guard on `_streamResult`. */
  private readonly createStream: (
    facts: RuntimeExecutionFacts | null,
    connectors?: ConnectorTools,
  ) => StreamTextResult<ToolSet, never>;

  /** Lazy runtime probe, then `createStream`; memoized by {@link streamInit}. */
  private readonly initializeStreamOnce: () => Promise<void>;

  /** Memoized {@link streamReady} promise; initialization runs at most once. */
  private streamInit: Promise<void> | null = null;

  private readonly usesOllama: boolean;

  private readonly hasConnectorTools: boolean;

  /** True when this agent's tool selection can use backend-probed execution facts. */
  private readonly probesRuntime: boolean;
  /** A continued run's system prompt as first sent; it is used as is, never rebuilt. */
  private readonly savedSystem?: string;
  /** A continued run's trace prompt as first recorded, free of run-specific sections. */
  private readonly savedTraceSystem?: string;

  /** The tool context whose runtime scope keys fact discovery and the sync fallback. */
  private readonly toolCtx: ToolContext;

  /** The event bus for this agent's streaming output. */
  public readonly eventBus: AgentEventBus;

  private readonly resolveResult?: (
    streamResult: StreamTextResult<ToolSet, never>,
    validatedResponse?: unknown,
  ) => TResult | Promise<TResult>;

  /** The structured result captured by the `response` tool, or `null` until it fires. */
  private _capturedResponse: TResult | null = null;

  private readonly hostManagedTurns: boolean;
  private candidateAcceptancePending = false;

  /** Set when a response is accepted, ahead of any async `resolveResult`, to distinguish a clean finish from an abort. */
  private _responseToolFired = false;
  private _runEndingToolFired = false;
  private responseValidationError: Error | undefined;
  private onResponseRejected?: (feedback: string) => void;
  private responseCorrections = 0;

  /** Raw structured result submitted to the response tool, retained for root-span output. */
  private _responseToolResult: unknown;

  /** Resolves the instant `response` captures the result, so {@link consume} can return early and drain in the background. */
  private _resolveResponseCaptured!: (result: TResult) => void;
  private _rejectResponseCaptured!: (err: unknown) => void;
  public readonly responseCaptured: Promise<TResult> = new Promise(
    (resolve, reject) => {
      this._resolveResponseCaptured = resolve;
      this._rejectResponseCaptured = reject;
    },
  );

  /** Rejects when the background drain errors, so a custom resolver racing `streamResult.response` isn't blocked by a wedged stream. */
  private _drainRejection: Promise<never> = new Promise<never>(() => {});

  /** Finishes after teardown; rejects late errors that early response capture could not report. */
  public drained: Promise<void> = Promise.resolve();

  /** Identifier for this agent when it is running as a subagent. */
  private readonly subagentId?: string;

  /** Display label for span name / `gen_ai.agent.name`; the id stays the join key. */
  private readonly subagentName?: string;
  /** Operating mode (tools surface); used for run-span attribution. */
  private readonly agentMode: AgentMode;
  private readonly requiresResponse: boolean;
  /** The current open assistant message id (`msg_…`); minted on `start-step` in {@link consume}, `null` between steps. */
  private currentMessageId: string | null = null;

  /** Per-run stream counters for deterministic id derivation via {@link streamIdFactory}. */
  private streamStepIndex = -1;

  /** Reported on the next step, so only a reset the model continued from is announced. */
  private pendingCompaction: ContextCompaction | null = null;
  /** Results cleared while preparing the next step, announced with that step's id. */
  private pendingClears: { toolCallId: string; value: string }[] = [];

  private streamTextPartIndex = 0;

  /** Per-command executor for local-mode command execution; disposed on consume() completion. */
  private readonly commandShell?: PerCommandShell;

  /**
   * This agent's Playwright MCP browser session. Either constructed fresh
   * by this agent (when no `browserSession` was passed in) or supplied by
   * the caller (`spawn_pentest_agent` passes the orchestrator's own live
   * session, so a worker's navigations, cookies and storage writes stay in
   * the orchestrator's browser).
   *
   * Only populated for non-sandbox (local MCP) mode. In sandbox mode,
   * browser state is already shared via the sandbox's per-sandbox
   * Playwright user-data directory, so no host-side session object is
   * needed.
   */
  public readonly browserSession?: PlaywrightMcpSession;

  /**
   * True when this agent constructed its own {@link browserSession} (no
   * `browserSession` was passed in). Only the owner disconnects it on
   * `consume()` completion — an inherited session is torn down by whoever
   * created it (e.g. `spawn_pentest_agent` for worker clones), so we must
   * never disconnect a session we don't own.
   */
  private readonly ownsBrowserSession: boolean;

  /** Guards against double force-kill across the drain-finally and result-capture paths. */
  private browserDisconnected = false;
  private shellDisposed = false;

  private readonly backgroundJobs?: BackgroundJobs;
  private readonly inbox?: AgentInbox;
  private readonly localInbox?: InProcessInbox;
  private readonly spawner: SubagentSpawner;
  private unregisterInbox?: () => void;
  /** Drained at a refused `response`, handed to the model at the next step. */
  private readonly heldInbound: InboundMessage[] = [];
  /** The step in flight is the last the stop conditions allow, so its response cannot be refused. */
  private onFinalStep = false;
  private readonly stepInterrupt = createStepInterrupt();
  /** Listeners started by this agent's callback helper tools; drained on finalization. */
  private readonly callbackListeners = new CallbackListenerRegistry();
  // Cached dispose barrier — repeat disposeOwnedShell() calls return the
  // same settlement wait instead of a fire-and-forget.
  private shellDisposeBarrier: Promise<void> | null = null;

  private readonly abortSignal?: AbortSignal;

  private readonly streamIdFactory?: StreamIdFactory;

  /** Recorded-run durable context authority; flushed (and failing) in finalizeRun. */
  private readonly contextRecorder?: RunContextRecorder;

  /** The user-facing prompt passed to the model. */
  public readonly userPrompt: string;

  /** The session this agent is operating within. */
  private readonly _session: SessionInfo;

  /** Agent-local message persistence (debounce + serialized writes). */
  private readonly writer!: AgentMessageWriter;
  private readonly plan?: PlanProjection;
  private readonly toolRecorder?: import("../runtime/runToolStore").ToolExecutionRecorder;

  /** Closes an interrupted step: synthetic results, reconstruction, write. */
  private readonly finalizeInterruptedStep!: (
    input: FinalizeInterruptedStepInput,
  ) => Promise<void>;

  private messagesPath: string | null = null;
  private finalSnapshotFailure: { error: unknown } | undefined;

  /** Serializes agent-owned messages.json writes in enqueue order. */
  /**
   * Async factory that creates a session when one is not provided,
   * then constructs the agent. Use this instead of `new` when you
   * want the agent to own session lifecycle.
   *
   * Pass an existing `session` to reuse one (console integration,
   * subagent spawning, etc.).
   */
  static async create<TResult = void>(
    input: CreateAgentInput<TResult>,
  ): Promise<OffensiveSecurityAgent<TResult>> {
    let session = input.session;
    if (!session) {
      AgentModeSchema.parse(input.mode ?? "default");
      session = await createSession({
        targets: input.target ? [input.target] : [],
        config:
          input.reasoning === undefined
            ? input.sessionConfig
            : {
                ...input.sessionConfig,
                modelReasoning: {
                  model: input.model,
                  setting: input.reasoning,
                },
              },
        model: input.model,
        authConfig: input.authConfig,
        userMessage: input.prompt,
        onNameGenerated: input.onNameGenerated,
      });
    }
    return new OffensiveSecurityAgent({ ...input, session });
  }

  /** The session this agent is operating within. */
  get session(): SessionInfo {
    return this._session;
  }

  /** This agent's identity on the event bus (subagent's session id, or the root session's id). */
  private get busSessionId(): string {
    return this.subagentId ?? this._session.id;
  }

  constructor(input: OffensiveSecurityAgentInput<TResult>) {
    // Observed now so a resolver failure during teardown is not unhandled; awaiting callers still receive it.
    this.responseCaptured.catch(() => {});
    this.agentMode = AgentModeSchema.parse(input.mode ?? "default");
    // Before anything registers or subscribes, so a rejected input leaves nothing behind.
    const suppliedContext =
      input.suppliedContext === undefined
        ? undefined
        : parseSuppliedContext(input.suppliedContext);
    this.usesOllama = input.model.startsWith("ollama:");
    this.hasConnectorTools = input.connectorTools !== undefined;
    if (this.usesOllama && input.authConfig?.ollama) {
      // Loading updates this run's metadata, never the picker or another run.
      input = {
        ...input,
        authConfig: {
          ...input.authConfig,
          ollama: structuredClone(input.authConfig.ollama),
        },
      };
    }
    // A history saved before its task was recorded starts after it; Bedrock rejects one without a user turn first.
    const { messages, prompt } = input;
    if (messages?.length && messages[0]?.role !== "user" && prompt)
      input = {
        ...input,
        messages: [{ role: "user", content: prompt }, ...messages],
      };
    this._session = input.session;
    this.subagentId = input.subagentId;
    this.subagentName = input.subagentName;
    this.hostManagedTurns = input.onTurnCandidate !== undefined;
    this.candidateAcceptancePending =
      this.hostManagedTurns &&
      Boolean(input.responseSchema || input.runEndingTools?.length);
    this.requiresResponse = Boolean(input.responseSchema);
    this.abortSignal = input.abortSignal;
    this.streamIdFactory = input.streamIdFactory;
    // A trace prompt only stands for a saved system prompt; a rebuilt one is traced as built.
    if (input.messages?.length && input.systemPrompt !== undefined) {
      this.savedSystem = input.systemPrompt;
      this.savedTraceSystem = input.traceSystemPrompt;
    }
    this.contextRecorder = input.contextRecorder;
    this.userPrompt = input.prompt;
    this.eventBus = input.eventBus ?? new AgentEventBus();

    // -- Resolve agent working directory ----------------------------------------
    // Explicit input wins over session config; command cwd and file-tool
    // scoping (fileWorkspaceRoot) are independent and resolved separately.
    const agentCwd =
      input.agentCwd ??
      input.session.config?.agentCwd ??
      input.session.rootPath;
    // Same precedence for the file-tool workspace: an explicit root (e.g. a
    // child agent's helper directory) wins over the session's remote root.
    const fileWorkspaceRoot =
      input.fileWorkspaceRoot ?? input.session.config?.remoteFileWorkspaceRoot;

    // -- Per-command executor (local mode only) -------------------------------
    // Shell survives command cancellation; only disposed in consume() after the
    // stream ends, or when the agent is fully killed.
    if (!input.sandbox) {
      this.commandShell = new PerCommandShell({
        cwd: agentCwd,
        env: input.environmentVariables,
      });
      if (input.commandCancelHandle) {
        const shell = this.commandShell;
        input.commandCancelHandle.cancel = () => shell.cancelCurrentCommand();
      }
    }

    // -- Browser session (local MCP mode only) -------------------------------
    // Either inherit from the parent agent (e.g. pentest orchestrator handing
    // its authenticated context down via spawn_pentest_agent) or construct a
    // fresh one. The session itself does not spawn the MCP child / Chromium
    // until the first browser tool call, so eager construction is cheap even
    // for agents that never use browser tools. Sandbox-mode agents already
    // share browser state via the sandbox's per-sandbox Playwright user-data
    // dir, so they don't need a session object on the host.
    if (!input.sandbox) {
      this.ownsBrowserSession = !input.browserSession;
      this.browserSession =
        input.browserSession ??
        new PlaywrightMcpSession({
          headerPolicy: resolveBrowserHeaderPolicy(input.session, input.target),
          display: input.display,
          headless:
            input.mode === "plan"
              ? undefined
              : nativeDesktopBrowserHeadless(input),
          engine: input.browserEngine,
        });
      // Owned sessions aren't wired through createBrowserTools' abort path
      // (existingSession skips that listener). Disconnect on abort so timeout/
      // pause reaps Camoufox even when consume()'s drain is still unwinding.
      if (this.ownsBrowserSession && this.abortSignal) {
        const onAbort = () => {
          void this.disconnectOwnedBrowser();
        };
        if (this.abortSignal.aborted) onAbort();
        else
          this.abortSignal.addEventListener("abort", onAbort, { once: true });
      }
    } else {
      this.ownsBrowserSession = false;
    }

    // -- Step trace (trace.jsonl) ---------------------------------------------
    // Created before tools so the checkpoint_state tool can reference it.
    const messagesDir =
      input.messagesDir ??
      (input.subagentId
        ? join(input.session.rootPath, "subagents", input.subagentId)
        : input.session.rootPath);
    const tracePath = input.subagentId
      ? join(
          input.session.rootPath,
          "subagents",
          `${input.subagentId}.trace.jsonl`,
        )
      : join(messagesDir, "trace.jsonl");
    const traceWriter = new StepTraceWriter({
      tracePath,
      agentId: input.subagentId ?? null,
      eventBus: this.eventBus,
    });

    // -- Messages persistence -------------------------------------------------
    if (!existsSync(messagesDir)) {
      mkdirSync(messagesDir, { recursive: true });
    }
    this.messagesPath = join(messagesDir, "messages.json");

    // Agent-local persistence: debounce, latest snapshot, and the
    // serialized write queue live in the writer (see ./messagePersistence).
    this.writer = new AgentMessageWriter({
      messagesPath: this.messagesPath,
      eventsPath: join(messagesDir, "events.jsonl"),
    });
    // What a continued run's trackers replay; the model's messages can be compacted, this log is not.
    for (const event of RECORDED_EVENT_NAMES)
      this.eventBus.on(event, (payload) =>
        this.writer.appendEvent({ event, payload } as RecordedEvent),
      );
    if (input.activeTools.includes("update_plan")) {
      const recordedEvents =
        input.recordedEvents ?? loadSessionEvents(messagesDir);
      this.plan = createPlanProjection(
        this.eventBus,
        this.busSessionId,
        recordedEvents,
      );
      this.toolRecorder =
        input.toolExecutionRecorder ??
        createEventToolRecorder(this.writer, this.busSessionId, recordedEvents);
    } else {
      this.toolRecorder = input.toolExecutionRecorder;
    }
    const onToolCommitted = (event: {
      toolCallId: string;
      toolName: string;
      result: unknown;
    }) => this.plan?.accept({ ...event, sessionId: this.busSessionId });

    // -- Task directory (per-agent tasks, opt-in via taskDriven config) -------
    const taskDriven =
      input.session.config?.taskToolsVersion !== 1 &&
      (input.session.config?.taskDriven ?? false);
    const tasksDir =
      input.session.config?.taskToolsVersion === 1
        ? undefined
        : (input.tasksDir ??
          (taskDriven
            ? input.subagentId
              ? join(
                  input.session.rootPath,
                  "subagents",
                  `${input.subagentId}-tasks`,
                )
              : join(input.session.rootPath, "tasks")
            : undefined));

    // -- Tools ----------------------------------------------------------------
    const credentialManager =
      input.credentialManager ?? input.session.credentialManager;

    if (
      !input.sandbox &&
      !input.backends &&
      !input.contextRecorder &&
      !input.toolExecutionRecorder
    ) {
      this.backgroundJobs = new BackgroundJobs((state) => {
        this.eventBus.emit("background-job", {
          ...state,
          subagentId: this.subagentId,
        });
      });
      if (input.commandCancelHandle) {
        input.commandCancelHandle.cancelBackground = async (jobId) => {
          await this.backgroundJobs?.cancel(jobId);
        };
      }
    }
    const spawner = input.subagentSpawner ?? inProcessSubagentSpawner;
    this.spawner = spawner;
    if (
      !input.inbox &&
      !input.contextRecorder &&
      !input.toolExecutionRecorder
    ) {
      this.localInbox = new InProcessInbox(() =>
        (spawner.liveChildren?.(this.busSessionId) ?? []).some(
          (c) => !c.blocking,
        ),
      );
      this.unregisterInbox = registerInbox(this.busSessionId, this.localInbox);
    }
    this.inbox = input.inbox ?? this.localInbox;
    const toolCtx: ToolContext = {
      backgroundJobs: this.backgroundJobs,
      inbox: this.inbox,
      findingPolicy: input.findingPolicy,
      ...(input.attackSurfaceArtifactsPath
        ? { attackSurfaceArtifactsPath: input.attackSurfaceArtifactsPath }
        : {}),
      session: input.session,
      agentCwd,
      fileWorkspaceRoot,
      target: input.target,
      grpc: input.grpc,
      systemScope: input.systemScope,
      subagentDepth: input.subagentDepth,
      abortSignal: input.abortSignal,
      model: input.model,
      authConfig: input.authConfig,
      toolProtocol: input.toolProtocol,
      eventBus: this.eventBus,
      onStepFinish: input.forwardUsageCallbacksToSpawnedAgents
        ? input.onStepFinish
        : undefined,
      onCacheMetrics: input.forwardUsageCallbacksToSpawnedAgents
        ? input.onCacheMetrics
        : undefined,
      sandbox: input.sandbox,
      backends: input.backends,
      findingsRegistry: input.findingsRegistry,
      documentedFindingTitles: input.documentedFindingTitles,
      attackSurfaceRegistry: input.attackSurfaceRegistry,
      credentialManager,
      credentialReferences: input.credentialReferences,
      secretValues: runSecretValues(input),
      environmentVariables: input.environmentVariables,
      commandShell: this.commandShell,
      skillsRegistry: input.skillsRegistry,
      promptInjectionLibrary: input.promptInjectionLibrary,
      promptInjectionLibrarySource:
        input.promptInjectionLibrarySource ??
        input.session.config?.promptInjectionLibrarySource,
      traceWriter,
      tasksDir,
      plan: this.plan,
      enableThinking: input.enableThinking,
      thinkingEffort: input.thinkingEffort,
      openAIReasoningEffort: input.openAIReasoningEffort,
      reasoning: input.reasoning,
      surfaceIntegrationEnabled: input.surfaceIntegrationEnabled,
      projectThreatModel: input.projectThreatModel,
      planSubagentId: input.planSubagentId,
      subagentId: input.subagentId,
      browserSession: this.browserSession,
      // Propagate this agent's display so spawned workers run on the SAME
      // virtual desktop (their browsers belong to the same endpoint's stream),
      // rather than falling back to the process-wide DISPLAY (:0).
      display: input.display,
      // Spawn seam + durable hooks inherited by any sub-agent this agent spawns.
      // Resolve the default once here so every tool sees a guaranteed spawner.
      subagentSpawner: spawner,
      subagentConcurrency: input.subagentConcurrency,
      spawnableAgents: input.spawnableAgents,
      // Owned-listener cleanup seam: drained by finalizeRun/abortAndDrain.
      callbackListeners: this.callbackListeners,
      smsInbox: input.smsInbox,
      emailAdapterFor: input.emailAdapterFor,
      callbacks: input.callbacks,
      languageModelMiddleware: input.languageModelMiddleware,
      usageRecorder: input.usageRecorder,
      toolExecutionContext: input.toolExecutionContext,
      streamIdFactory: input.streamIdFactory,
      connectorTools: input.connectorTools,
    };

    // -- Effective tool selection (names only — factories run below) ---------
    const hasEmail =
      (input.session.config?.emailIntegration?.inboxes?.length ?? 0) > 0;
    const hasSmtp = !!input.session.config?.smtpConfig;
    const emailToolSet = new Set<string>(EMAIL_TOOL_NAMES_ACTIVE);
    const smsToolSet = new Set<string>(SMS_TOOL_NAMES_ACTIVE);
    const hasSms = sessionHasSmsPasswordless(input.session);
    const passesEmailSmsGates = (t: string): boolean => {
      if (smsToolSet.has(t)) return hasSms;
      if (!emailToolSet.has(t)) return true;
      if (t === SEND_EMAIL_TOOL_NAME) return hasSmtp;
      return hasEmail;
    };

    let activeTools = (input.activeTools as string[]).filter(
      passesEmailSmsGates,
    );
    if (input.mode === "plan") {
      const planSet = new Set<string>(PLAN_MODE_TOOL_NAMES);
      activeTools = activeTools.filter((t) => planSet.has(t));
    }

    if (input.findingPolicy === "external") {
      activeTools = activeTools.filter(
        (name) => name !== "document_vulnerability",
      );
    }

    activeTools = filterWorkspaceToolsForRun(
      activeTools,
      input.prompt,
      input.approvalGate !== undefined,
    );

    toolCtx.activeToolNames = activeTools;
    const builtinTools = createToolsForNames(toolCtx, activeTools);

    const extraTools =
      input.findingPolicy === "external" && input.extraTools
        ? Object.fromEntries(
            Object.entries(input.extraTools).filter(
              ([name]) => name !== "document_vulnerability",
            ),
          )
        : input.extraTools;
    let tools: ToolSet = extraTools
      ? { ...builtinTools, ...extraTools }
      : { ...builtinTools };

    // Record the canonical result; deterministic citation labels are presentation.
    if (this.toolRecorder) {
      tools = wrapRecordedTools(tools, this.toolRecorder, onToolCommitted);
    }
    if (input.citesToolCalls) {
      tools = withToolCallIds(tools);
    }

    // -- Approval gate wrapping -----------------------------------------------
    if (input.approvalGate) {
      tools = wrapToolsWithApprovalGate(
        tools,
        input.approvalGate,
        AGENT_PAUSE_TOOLS,
      );
    }

    // -- Response schema → auto capture / stop / resolve ----------------------
    let resolveInStreamContext: ReturnType<typeof AsyncLocalStorage.snapshot>;
    const onTurnCandidate = input.onTurnCandidate;
    let candidateResponse: { result: unknown; toolCallId: string } | undefined;
    let retainedResponse: typeof candidateResponse;
    let endingAttemptPending = false;
    let finishFailure: { error: unknown } | undefined;
    const captureResponse = (result: unknown) => {
      this._responseToolFired = true;
      this._responseToolResult = result;
      if (RESPONSE_DEBUG) {
        rlog.warn(
          `[response-debug] response tool EXECUTED (captured) session=${this.busSessionId} ` +
            `resultBytes=${responseArgBytes(result)} — happy path`,
        );
      }
      // With a custom resolveResult (e.g. TargetedPentestAgent), the raw schema result must be funnelled through it before fulfilling consume()'s race.
      const customResolve = input.resolveResult;
      if (customResolve) {
        void Promise.resolve()
          .then(() => {
            // Race .response against _drainRejection so a wedged stream can't hang a resolver awaiting it.
            const sr = this.streamResult;
            const guarded = Object.create(sr, {
              response: {
                get: () => Promise.race([sr.response, this._drainRejection]),
              },
            });
            return resolveInStreamContext(customResolve, guarded, result);
          })
          .then((resolved) => {
            this._capturedResponse = resolved;
            this._resolveResponseCaptured(resolved);
          })
          .catch((err) => {
            this._rejectResponseCaptured(err);
          });
        return;
      }
      this._capturedResponse = result as TResult;
      this._resolveResponseCaptured(result as TResult);
    };
    if (input.responseSchema) {
      tools = {
        ...tools,
        [RESPONSE_TOOL_NAME]: createResponseTool(
          input.responseSchema,
          (result, options) => {
            if (this.backgroundJobs?.hasPending)
              throw new Error(
                "Background jobs still have pending results. Continue independent work or end with a brief waiting message; completion notices arrive automatically. Submit your final response after incorporating those results.",
              );
            if (input.onTurnCandidate) {
              candidateResponse = { result, toolCallId: options.toolCallId };
            } else captureResponse(result);
          },
          input.validateResponse
            ? (result) => {
                const feedback = input.validateResponse?.(result);
                this.responseValidationError = feedback
                  ? new Error(feedback)
                  : undefined;
                if (feedback) this.onResponseRejected?.(feedback);
                return feedback;
              }
            : undefined,
        ),
      };
    }

    // The turn is about to finish: queued messages are read and background children settled before a run-ending tool is accepted.
    for (const name of [RESPONSE_TOOL_NAME, ...(input.runEndingTools ?? [])]) {
      const endingTool = tools[name];
      if (!endingTool?.execute) continue;
      const accept = endingTool.execute;
      tools[name] = {
        ...endingTool,
        execute: async (args, options) => {
          const refusal = await this.refuseRunEnd(name);
          if (refusal) return refusal;
          if (!onTurnCandidate && name !== RESPONSE_TOOL_NAME)
            this._runEndingToolFired = true;
          return accept(args, options);
        },
      };
    }

    if (input.toolExecutionContext) {
      tools = wrapToolExecutionContext(tools, input.toolExecutionContext);
    }

    if (input.resolveResult) {
      this.resolveResult = input.resolveResult;
    } else if (input.responseSchema) {
      this.resolveResult = () => {
        if (this._capturedResponse !== null) return this._capturedResponse;
        return undefined as TResult;
      };
    }

    let stopWhen = input.stopWhen;
    if (input.responseSchema || input.runEndingTools?.length) {
      const responseStop: StopCondition<ToolSet> = () =>
        onTurnCandidate
          ? endingAttemptPending
          : this._responseToolFired || this._runEndingToolFired;
      if (!stopWhen) {
        stopWhen = responseStop;
      } else if (Array.isArray(stopWhen)) {
        stopWhen = [...stopWhen, responseStop];
      } else {
        stopWhen = [stopWhen, responseStop];
      }
    }

    const canonicalActiveTools = activeTools;
    const canonicalToolNames = Object.keys(tools);
    const runtimeProfile = resolveModelRuntimeProfile(
      input.model,
      citingToolProtocol(input.citesToolCalls, input.toolProtocol),
    );
    let codeModeInstructions = "";
    if (runtimeProfile.protocol !== "direct") {
      const canonicalTools = tools;
      const selectedNames = activeTools.filter((name) =>
        Object.hasOwn(canonicalTools, name),
      );
      if (input.responseSchema && !selectedNames.includes(RESPONSE_TOOL_NAME)) {
        selectedNames.push(RESPONSE_TOOL_NAME);
      }
      const { direct, nested } = resolveCodeModeToolPresentation({
        activeTools: selectedNames,
        extraTools: Object.keys(input.extraTools ?? {}),
        directTools: input.directTools,
        nestedTools: input.nestedTools,
      });
      const invoker = new CanonicalCapabilityInvoker({
        tools: canonicalTools,
        allowedTools: nested,
        eventBus: this.eventBus,
        sessionId: this.busSessionId,
        subagentId: this.subagentId,
        getMessageId: () => this.currentMessageId ?? undefined,
        getToolPartId: (toolCallId) =>
          input.streamIdFactory?.({ kind: "tool-part", toolCallId }) ??
          newPartId(),
      });
      this.codeModeRuntime = new CodeModeRuntime(
        invoker,
        nested,
        input.onCodeCellComplete,
      );
      tools = createCodeModeTools(
        runtimeProfile.protocol,
        this.codeModeRuntime,
        invoker.tools,
        direct,
      );
      if (this.toolRecorder) {
        const recorded = wrapRecordedTools(
          { exec: tools.exec, wait: tools.wait },
          this.toolRecorder,
          onToolCommitted,
        );
        tools = { ...tools, ...recorded };
      }
      activeTools = Object.keys(tools);
      codeModeInstructions = buildCodeModeInstructions(runtimeProfile.protocol);
    }

    // -- Connector tools ------------------------------------------------------
    // Listed during async init and added after code mode, so they are always
    // direct tools. Wrapped in the same order as the built-in tools above.
    const reservedToolNames = new Set([
      ...canonicalToolNames,
      ...Object.keys(tools),
    ]);
    const listConnectorTools = async (): Promise<
      ConnectorTools | undefined
    > => {
      if (!input.connectorTools) return undefined;
      const connectors = await buildConnectorTools(input.connectorTools, {
        reservedNames: reservedToolNames,
        // Any gate allows write tools: auto-approve mode is meant to cover connector writes too.
        readOnlyOnly: this.agentMode === "plan" || !input.approvalGate,
        secretValues: toolCtx.secretValues,
      });
      let wrapped = connectors.tools;
      if (this.toolRecorder) {
        wrapped = wrapRecordedTools(
          wrapped,
          this.toolRecorder,
          onToolCommitted,
        );
      }
      if (input.citesToolCalls) {
        wrapped = withToolCallIds(wrapped);
      }
      if (input.approvalGate) {
        wrapped = wrapToolsWithApprovalGate(wrapped, input.approvalGate);
      }
      if (input.toolExecutionContext) {
        wrapped = wrapToolExecutionContext(wrapped, input.toolExecutionContext);
      }
      return { ...connectors, tools: wrapped };
    };

    const preparedContextRef = {
      current: {
        messages: input.messages
          ? [...input.messages]
          : [
              {
                role: "user" as const,
                content: [{ type: "text" as const, text: input.prompt }],
              },
            ],
        responseMessageOffset: 0,
      },
    };
    const legacyMessages = (responseMessages: ModelMessage[]) => [
      ...preparedContextRef.current.messages,
      ...responseMessages.slice(
        preparedContextRef.current.responseMessageOffset,
      ),
    ];
    const persistedMessages = (messages: ModelMessage[]) => {
      // Cache-marked system messages are transport context; the next turn
      // supplies a fresh system prompt and must not replay saved copies.
      let first = 0;
      while (
        messages[first]?.role === "system" &&
        messages[first]?.providerOptions
      ) {
        first++;
      }
      return first === 0 ? messages : messages.slice(first);
    };

    this.finalizeInterruptedStep = createInterruptedStepFinalizer({
      eventBus: this.eventBus,
      sessionId: this.busSessionId,
      subagentId: this.subagentId,
      writer: this.writer,
      responseToolName: RESPONSE_TOOL_NAME,
      responseToolFired: () => this._responseToolFired,
      ...(RESPONSE_DEBUG
        ? { debugLog: (message: string) => rlog.warn(message) }
        : {}),
    });
    const schedulePersist = () => this.writer.schedulePersist();

    // -- System prompt ---------------------------------------------------------
    // Persona first; execution facts and the workspace section are appended by
    // the harness for every persona, so custom prompts no longer bypass them.
    // Facts are probed through the agent's actual command backend (see
    // ./runtimeContext) — asynchronous, so the stream is created once they settle.
    const baseSystemPrompt =
      input.system ??
      buildBaseSystemPrompt({
        sandboxMode: agentCwd === input.session.rootPath,
        findingPolicy: input.findingPolicy,
      });
    const commandPlatform = resolveCommandPlatform(toolCtx);
    // Run-specific like the workspace section, so it stays out of the prompt-version hash.
    const suppliedSection = suppliedContext
      ? `\n\n${suppliedContextSection(suppliedContext)}`
      : "";
    const workspaceSection = buildSessionWorkspaceSection(
      input.session,
      agentCwd,
      canonicalActiveTools,
      fileWorkspaceRoot,
      input.findingPolicy,
      { sandboxed: isSandboxed(input) },
    );
    // Bundled wordlist paths are host-local: advertise them only when
    // commands execute locally.
    const bundledAssets =
      input.backends || input.sandbox ? null : buildBundledAssetsSection();
    const assembleBaseSystemPrompt = (
      facts: RuntimeExecutionFacts | null,
      connectorSection: string,
    ): string => {
      const sections: string[] = [
        baseSystemPrompt,
        codeModeInstructions,
      ].filter(Boolean);
      if (facts) {
        sections.push(
          buildRuntimeContextSection(facts, {
            platform: commandPlatform,
          }),
        );
      }
      if (bundledAssets) sections.push(bundledAssets);
      if (connectorSection) sections.push(connectorSection);
      return sections.join("\n\n");
    };
    this.toolCtx = toolCtx;
    // Only agents whose tools can execute commands, touch files, or run
    // PoCs get a runtime probe — for anyone else the facts are noise and the
    // probe is a wasted subprocess.
    this.probesRuntime = canonicalActiveTools.some((name) =>
      RUNTIME_CAPABLE_TOOL_NAMES.has(name),
    );

    // -- Init record + stream --------------------------------------------------
    // Created by async initialization (streamReady) so the AI SDK telemetry
    // binds to the span active at first consumption (this agent's
    // invoke_agent span in consume()) and the system prompt can embed
    // backend-probed facts. The synchronous escape hatch calls the same
    // factory with settled-or-unknown facts — never host facts — guarded so
    // exactly one model stream exists either way.
    // A run started from history is a continuation: everything queued for it is its first input.
    let continuing = !!input.messages?.length;
    this.createStream = (facts, connectors) => {
      // The detached resolver belongs to the stream owner, not its closing response tool.
      resolveInStreamContext = AsyncLocalStorage.snapshot();
      // Hash only the base system prompt (excluding session workspace paths
      // and supplied context) so the hash is stable across runs with identical
      // prompt versions. A continuation never hashes its saved prompt, which
      // carries those sections. No step record can precede this init line:
      // steps only originate from the stream created below.
      const baseWithFacts =
        this.savedTraceSystem ??
        assembleBaseSystemPrompt(facts, connectors?.promptSection ?? "");
      const system =
        this.savedSystem ?? baseWithFacts + suppliedSection + workspaceSection;
      let promptAnnounced = false;
      const streamTools = connectors
        ? { ...tools, ...connectors.tools }
        : tools;
      const streamActiveTools = connectors
        ? [...activeTools, ...connectors.names]
        : activeTools;
      traceWriter.writeInit({
        model: input.model,
        systemPrompt: baseWithFacts,
        activeTools: streamActiveTools,
        sessionId: input.session.id,
        target: input.target,
      });
      const middleware = input.languageModelMiddleware;
      const startup = usesBasetenEndpoint(
        input.model,
        input.authConfig?.customProviders,
      )
        ? basetenStartup(input.model, (event) =>
            this.eventBus.emit("model-loading", {
              ...event,
              sessionId: this.busSessionId,
              subagentId: this.subagentId,
            }),
          )
        : undefined;
      return streamResponse({
        prompt: input.prompt,
        system,
        onSystemPromptPrepared: (effectiveSystem) => {
          if (promptAnnounced) return;
          promptAnnounced = true;
          this.eventBus.emit("system-prompt", {
            system: effectiveSystem,
            subagentId: this.subagentId,
            sessionId: this.busSessionId,
          });
          // Step -1 precedes the first model step, so a durable replay mints the same ids.
          if (!input.messages?.length)
            this.eventBus.emit("run-prompt", {
              text: input.prompt,
              system: effectiveSystem,
              traceSystem: baseWithFacts,
              ...(suppliedContext
                ? { suppliedContext: suppliedContextReceipt(suppliedContext) }
                : {}),
              subagentId: this.subagentId,
              sessionId: this.busSessionId,
              messageId:
                this.streamIdFactory?.({ kind: "message", stepIndex: -1 }) ??
                newMessageId(),
              partId:
                this.streamIdFactory?.({
                  kind: "text-part",
                  stepIndex: -1,
                  textPartIndex: 0,
                }) ?? newPartId(),
            });
        },
        harness: input.harness,
        model: input.model,
        messages: input.messages,
        tools: streamTools,
        activeTools: streamActiveTools,
        stopWhen,
        remainingPrimarySteps: input.remainingPrimarySteps,
        finalStepTools: onTurnCandidate
          ? [
              ...new Set([
                ...(input.responseSchema ? [RESPONSE_TOOL_NAME] : []),
                ...(input.runEndingTools ?? []),
                REPORT_ERROR_TOOL_NAME,
              ]),
            ].filter(
              (name) =>
                streamActiveTools.includes(name) && streamTools[name]?.execute,
            )
          : (input.responseSchema
              ? [RESPONSE_TOOL_NAME]
              : input.runEndingTools?.length
                ? input.runEndingTools
                : undefined
            )?.concat(
              streamActiveTools.includes(REPORT_ERROR_TOOL_NAME)
                ? [REPORT_ERROR_TOOL_NAME]
                : [],
            ),
        toolChoice: "auto",
        getTurnContinuation: onTurnCandidate
          ? async (steps, finishReason) => {
              if (finishFailure) throw finishFailure.error;
              this.candidateAcceptancePending = true;
              await input.toolExecutionRecorder?.flush();
              const last = steps.at(-1);
              // A call held for approval ends the turn; its decision resumes it.
              if (
                last?.content.some(
                  (part) => part.type === "tool-approval-request",
                )
              ) {
                this.candidateAcceptancePending = false;
                return undefined;
              }
              const calls: TurnCandidateToolCall[] = (
                last?.toolCalls ?? []
              ).map((call) => {
                const outcome = last?.content.findLast(
                  (part) =>
                    (part.type === "tool-result" ||
                      part.type === "tool-error") &&
                    part.toolCallId === call.toolCallId,
                );
                if (
                  !outcome ||
                  (outcome.type !== "tool-result" &&
                    outcome.type !== "tool-error")
                )
                  throw new Error(
                    `Tool ${call.toolCallId} did not produce a settled outcome`,
                  );
                return {
                  toolCallId: call.toolCallId,
                  toolName: call.toolName,
                  input: call.input,
                  outcome:
                    outcome.type === "tool-result"
                      ? { type: "result", result: outcome.output }
                      : {
                          type: "error",
                          error: {
                            name:
                              outcome.error instanceof Error
                                ? outcome.error.name
                                : "Error",
                            message:
                              outcome.error instanceof Error
                                ? outcome.error.message
                                : String(outcome.error),
                          },
                        },
                };
              });
              if (candidateResponse) {
                if (
                  calls.find(
                    (call) => call.toolCallId === candidateResponse?.toolCallId,
                  )?.outcome.type === "result"
                )
                  retainedResponse = candidateResponse;
                else candidateResponse = undefined;
              }
              const result = calls.findLast((call) =>
                candidateResponse
                  ? call.toolCallId === candidateResponse.toolCallId
                  : call.toolName === RESPONSE_TOOL_NAME ||
                    input.runEndingTools?.includes(call.toolName),
              );
              const conditions = input.stopWhen
                ? Array.isArray(input.stopWhen)
                  ? input.stopWhen
                  : [input.stopWhen]
                : [];
              const stopped = (
                await Promise.all(
                  conditions.map((condition) =>
                    condition({ steps: [...steps] }),
                  ),
                )
              ).some(Boolean);
              const canContinue =
                !stopped && (input.remainingPrimarySteps?.() ?? Infinity) > 0;
              const toolCounts = new Map<string, number>();
              for (const step of steps)
                for (const call of step.toolCalls)
                  toolCounts.set(
                    call.toolName,
                    (toolCounts.get(call.toolName) ?? 0) + 1,
                  );
              const candidate: TurnCandidate = {
                completedSteps: steps.length,
                canContinue,
                toolCallCounts: Object.fromEntries(toolCounts),
                batch: { step: steps.length, calls },
                ...(result
                  ? {
                      ...result,
                      kind: candidateResponse ? "response" : "tool",
                      result: candidateResponse
                        ? candidateResponse.result
                        : result.outcome.type === "result"
                          ? result.outcome.result
                          : undefined,
                    }
                  : {
                      kind: "stop",
                      reason: canContinue ? "natural" : "limit",
                      finishReason,
                      text: last?.text ?? "",
                    }),
              };
              await this.writer.waitForPendingWrites();
              if (this.writer.eventsLost)
                throw new Error(
                  "Agent event log is incomplete; the turn cannot be accepted",
                );
              input.abortSignal?.throwIfAborted();
              const decision = await onTurnCandidate(candidate);
              input.abortSignal?.throwIfAborted();
              if (decision.action === "continue") {
                if (!canContinue)
                  throw new Error(
                    "Agent turn limit exhausted; continuation is refused",
                  );
                if (decision.messages.length === 0)
                  throw new Error("A continued candidate requires a message");
                candidateResponse = undefined;
                endingAttemptPending = false;
                this._runEndingToolFired = false;
                return decision;
              }
              const responseId =
                decision.responseToolCallId ?? candidateResponse?.toolCallId;
              if (responseId !== undefined) {
                if (retainedResponse?.toolCallId !== responseId)
                  throw new Error(
                    "Host selected an unavailable structured response",
                  );
                captureResponse(retainedResponse.result);
              }
              this.candidateAcceptancePending = false;
              return { action: "accept" };
            }
          : undefined,
        getFinalResponseMessages:
          input.recoverIncompleteResponse && input.responseSchema
            ? (finishReason) => {
                if (
                  this._responseToolFired ||
                  this.responseCorrections >= MAX_RESPONSE_CORRECTIONS
                )
                  return [];
                this.responseCorrections++;
                rlog.warn("Retrying incomplete structured response", {
                  sessionId: this.busSessionId,
                  finishReason,
                  attempt: this.responseCorrections,
                });
                return [
                  {
                    role: "user",
                    content:
                      "Your run ended without an accepted response tool result. Continue from the evidence already collected; do not restart the investigation. Submit the required response tool with concise results and every required coverage entry. If a previous response was rejected, correct its validation feedback. Keep limitations explicit; never invent evidence or claim untested work is complete.",
                  },
                ];
              }
            : undefined,
        getPendingMessages: !this.inbox
          ? undefined
          : async (wait, finalStep = false) => {
              this.onFinalStep = finalStep;
              const jobs =
                (await this.backgroundJobs?.notifications(false, toolCtx)) ??
                [];
              // Queued messages are read before the last step, since its response is accepted as is.
              const inbound = await this.inbox?.drain({
                wait: false,
                mode: wait || finalStep || continuing ? "all" : "steer",
              });
              continuing = false;
              const ready = this.deliver([
                ...jobs,
                ...this.heldInbound.splice(0),
                ...(inbound ?? []),
              ]);
              if (ready.length || !wait) return ready;
              // ponytail: waits on one source at a time, jobs first; a push during a job wait lands at the next boundary
              if (this.backgroundJobs?.hasPending)
                return this.deliver(
                  await this.backgroundJobs.notifications(true, toolCtx),
                );
              return this.deliver(
                (await this.inbox?.drain({
                  wait: true,
                  signal: this.abortSignal,
                })) ?? [],
              );
            },
        languageModelMiddleware: [
          ...[middleware ?? []].flat(),
          ...(startup ? [startup] : []),
          this.stepInterrupt.middleware,
        ],
        usageRecorder: input.usageRecorder,
        contextRecorder: input.contextRecorder,
        inferenceRecorder: input.inferenceRecorder,
        onContextPrepared: (context) => {
          preparedContextRef.current = {
            messages: [...context.messages],
            responseMessageOffset: context.responseMessageOffset,
          };
          if (this.inbox) {
            this.writer.setLatest(persistedMessages(context.messages));
          }
        },
        // Match retained-output ownership even with a custom messagesDir.
        sessionPath: input.subagentId
          ? join(input.session.rootPath, "subagents", input.subagentId)
          : input.session.rootPath,
        sessionId: this.busSessionId,
        onStepFinish: async (event) => {
          const auxiliaryModelEvent =
            event.response.id === "summarization" ||
            event.response.id === "tool-repair";
          const stepUsage = normalizeStepUsage(event);

          if (auxiliaryModelEvent) {
            traceWriter.recordStep([], stepUsage, { usageOnly: true });
            await input.onStepFinish?.(event);
            return;
          }

          if (onTurnCandidate)
            endingAttemptPending = event.toolCalls.some((call) =>
              call.toolName === RESPONSE_TOOL_NAME
                ? call.toolCallId === candidateResponse?.toolCallId
                : input.runEndingTools?.includes(call.toolName),
            );

          const canonical =
            input.contextRecorder?.latest() ??
            legacyMessages(event.response.messages);
          this.writer.setLatest(persistedMessages(canonical));
          schedulePersist();
          traceWriter.recordStep(
            event.response.messages as ModelMessage[],
            stepUsage,
          );
          this.eventBus.emit("step-finish", {
            messages: event.response.messages,
            subagentId: this.subagentId,
            sessionId: this.busSessionId,
            messageId: this.currentMessageId ?? undefined,
          });
          this.currentMessageId = null;
          await input.onStepFinish?.(event);
        },
        onSummarized: (compaction) => {
          preparedContextRef.current = {
            messages: [],
            responseMessageOffset: 0,
          };
          traceWriter.markSummarized();
          this.pendingCompaction = compaction;
        },
        onResultsCleared: (cleared) => {
          this.pendingClears.push(...cleared);
        },
        onFinish: async (event) => {
          // Flush any pending persistence before finishing
          this.writer.cancelTimer();
          // Skip if the interrupted-step finalizer already wrote the abort snapshot.
          if (!this.writer.syntheticsPersisted) {
            const finalMessages = persistedMessages(
              input.contextRecorder?.latest() ??
                this.writer.latest ??
                legacyMessages(event.response.messages),
            );
            this.writer.setLatest(finalMessages);
            await this.writer
              .enqueueWrite(finalMessages)
              .catch((error: unknown) => {
                this.finalSnapshotFailure ??= { error };
                if (onTurnCandidate) finishFailure ??= { error };
              });
          }
          try {
            await input.onFinish?.(event);
          } catch (error) {
            if (!onTurnCandidate) throw error;
            finishFailure ??= { error };
          }
        },
        abortSignal: input.abortSignal,
        authConfig: input.authConfig,
        onCacheMetrics: input.onCacheMetrics,
        enableThinking: input.enableThinking,
        thinkingEffort: input.thinkingEffort,
        openAIReasoningEffort: input.openAIReasoningEffort,
        reasoning: input.reasoning,
        silent: true,
      });
    };
    this.initializeStreamOnce = async () => {
      // The sync escape hatch may have created the stream while discovery was
      // pending — never a second model stream.
      if (this._streamResult !== null) return;
      if (this.usesOllama) {
        await prepareOllamaModel(
          input.model,
          input.authConfig?.ollama,
          this.abortSignal,
          (event) =>
            this.eventBus.emit("model-loading", {
              ...event,
              sessionId: this.busSessionId,
              subagentId: this.subagentId,
            }),
        );
      }
      // Abort-before-start skips the probe but still creates the stream so the
      // SDK surfaces the abort normally; a probe failure degrades the prompt
      // to unknown facts rather than failing the stream.
      const facts =
        this.probesRuntime && !this.savedSystem && !this.abortSignal?.aborted
          ? await probeRuntimeFacts(toolCtx).catch(
              (): RuntimeExecutionFacts => UNKNOWN_FACTS,
            )
          : null;
      const connectors = this.abortSignal?.aborted
        ? undefined
        : await listConnectorTools();
      // Re-check after the await: the escape hatch may have raced the probe.
      if (this._streamResult !== null) return;
      this._streamResult = this.createStream(facts, connectors);
    };
  }

  // ---------------------------------------------------------------------------
  // Stream access
  // ---------------------------------------------------------------------------

  /**
   * Asynchronous initialization seam: probe runtime facts through this
   * agent's command backend (only when its selected tools can use them), then
   * create the stream. Idempotent; every consumption entry point awaits it,
   * so the AI layer's prompt budgeting and recovery see the actual final
   * system text.
   */
  streamReady(): Promise<void> {
    this.streamInit ??= this.initializeStreamOnce();
    return this.streamInit;
  }

  /**
   * The underlying Vercel AI SDK stream result — synchronous escape hatch.
   * Always a real SDK result. Ollama callers must await {@link streamReady}
   * to load weights and resolve the context budget first. Other cold access uses facts
   * already settled for this runtime scope, else explicit unknown facts —
   * never host facts; callers needing freshly probed facts await
   * {@link streamReady}, `consume()`, or `fullStream` iteration instead.
   * Guarded so a cold access racing an in-flight probe never creates a
   * second model stream.
   */
  get streamResult(): StreamTextResult<ToolSet, never> {
    if (this._streamResult === null) {
      if (this.usesOllama) {
        throw new Error(
          "Await streamReady() before accessing an Ollama streamResult",
        );
      }
      if (this.hasConnectorTools) {
        throw new Error(
          "Await streamReady() before accessing streamResult when connectorTools is set",
        );
      }
      const facts =
        this.probesRuntime && !this.savedSystem
          ? (peekSettledRuntimeFacts(this.toolCtx) ?? UNKNOWN_FACTS)
          : null;
      this._streamResult = this.createStream(facts);
    }
    return this._streamResult;
  }

  /**
   * The raw async-iterable stream of chunks.
   * Equivalent to `streamResult.fullStream`; before initialization it
   * settles {@link streamReady} on first iteration, then delegates to the
   * real stream.
   */
  get fullStream(): AsyncIterable<TextStreamPart<ToolSet>> {
    if (this._streamResult !== null) {
      return this._streamResult.fullStream;
    }
    const self = this;
    return (async function* () {
      await self.streamReady();
      const stream = self._streamResult;
      if (stream === null) {
        throw new Error("Stream initialization did not produce a stream");
      }
      yield* stream.fullStream;
    })();
  }

  /**
   * Makes the agent instance itself async-iterable so callers can write:
   * ```ts
   * for await (const chunk of agent) { ... }
   * ```
   *
   * **Note:** The underlying stream can only be consumed once.
   */
  async *[Symbol.asyncIterator](): AsyncIterator<TextStreamPart<ToolSet>> {
    await this.streamReady();
    for await (const chunk of this.streamResult.fullStream) {
      yield chunk;
    }
  }

  // ---------------------------------------------------------------------------
  // Convenience helpers
  // ---------------------------------------------------------------------------

  /**
   * Consume the stream, emitting each chunk on the {@link eventBus}, then
   * resolve the final result.
   *
   * Each AI SDK stream part is forwarded to the bus via
   * {@link AgentEventBus.emitStreamPart}, tagged with this agent's
   * `subagentId` when present.
   *
   * @returns The value produced by `resolveResult`, or `void` if none was provided.
   */
  async consume(options: {
    allowIncomplete: true;
  }): Promise<TResult | IncompleteStructuredResponse>;
  async consume(): Promise<TResult>;
  async consume(options?: {
    allowIncomplete: true;
  }): Promise<TResult | IncompleteStructuredResponse> {
    const sid = this.subagentId;
    const bus = this.eventBus;
    const validationErrors: string[] = [];
    if (options?.allowIncomplete)
      this.onResponseRejected = (feedback) => validationErrors.push(feedback);
    let incomplete = false;

    const runConsume = async (): Promise<
      TResult | IncompleteStructuredResponse
    > => {
      // Reset per-run stream counters so a replayed run derives the same ids.
      this.streamStepIndex = -1;
      this.streamTextPartIndex = 0;
      // Tool-call part ids are minted once and reused for the WHOLE session, never reset per step.
      const toolParts = new Map<string, string>();
      const ids: StreamIdContext = {
        // The TUI routes any event with a subagentId into a subagent panel, so
        // the orchestrator must leave it undefined; only real subagents set it.
        subagentId: this.subagentId,
        sessionId: this.busSessionId,
        messageId: undefined,
        textPartId: undefined,
        toolPartId: (toolCallId: string) => {
          let p = toolParts.get(toolCallId);
          if (!p) {
            p =
              this.streamIdFactory?.({ kind: "tool-part", toolCallId }) ??
              newPartId();
            toolParts.set(toolCallId, p);
          }
          return p;
        },
      };

      // Tool lifecycle state: in-flight calls awaiting a result, completed but
      // unpersisted results (PR #779), streamed arg text, and deferred tool
      // errors — all owned by the tracker (see ./toolLifecycle).
      const tracker = new ToolLifecycleTracker();
      let streamError: unknown;
      let hasStreamError = false;
      let responseError: unknown;
      let schemaRejected = false;
      let reportErrorCompleted = false;

      // Opt-in stall watchdog + response-tool tracer (see ./streamDiagnostics).
      const diagnostics = new StreamDiagnostics({
        sessionId: this._session.id,
        subagentId: sid,
        inFlightTools: () => tracker.inFlightTools,
        responseToolFired: () => this._responseToolFired,
        responseToolName: RESPONSE_TOOL_NAME,
      });
      diagnostics.start();

      try {
        // Initialize (runtime probe + stream creation) inside the span so
        // telemetry binds to this agent's invoke_agent span.
        await this.streamReady();
        // 1–3. Iterate the stream: observe diagnostics, apply the part (id
        // bookkeeping, tracker updates, step-close emissions), forward it.
        for await (const chunk of this.streamResult.fullStream) {
          diagnostics.observeChunk(chunk);
          if (
            chunk.type === "tool-call" &&
            chunk.toolName === RESPONSE_TOOL_NAME &&
            chunk.invalid &&
            InvalidToolInputError.isInstance(chunk.error)
          ) {
            schemaRejected = true;
          }
          if (
            chunk.type === "tool-error" &&
            chunk.toolName === RESPONSE_TOOL_NAME
          ) {
            responseError = chunk.error;
            this.responseValidationError = undefined;
          }
          if (
            chunk.type === "tool-result" &&
            chunk.toolName === REPORT_ERROR_TOOL_NAME &&
            !chunk.preliminary &&
            typeof chunk.output === "object" &&
            chunk.output !== null &&
            (chunk.output as { success?: unknown }).success === true
          ) {
            reportErrorCompleted = true;
          }
          this.applyStreamPart(chunk, { ids, tracker, diagnostics });
          bus.emitStreamPart(chunk, ids);
        }
        // The tracker keeps completed results: an abort with no trailing
        // finish-step needs them for the finalization snapshot.
      } catch (err) {
        // 4. Capture the error; finalization below still runs.
        streamError =
          this.abortSignal?.aborted && isGenericAbortError(err)
            ? agentAbortReason(this.abortSignal)
            : err;
        hasStreamError = true;
      } finally {
        // Preserve an already-observed abort if cleanup subsequently fails.
        if (!hasStreamError && this.abortSignal?.aborted) {
          streamError = agentAbortReason(this.abortSignal);
          hasStreamError = true;
        }
        // 5–7. Close the interrupted step, dispose owned resources, settle.
        const finalizeError = await this.finalizeRun({
          tracker,
          diagnostics,
          ids,
          streamError,
        });
        if (!hasStreamError && this.finalSnapshotFailure) {
          streamError = this.finalSnapshotFailure.error;
          hasStreamError = true;
        }
        // Teardown failures must not replace the originating run failure.
        if (!hasStreamError && finalizeError !== null) {
          streamError = finalizeError;
          hasStreamError = true;
        }
      }

      if (hasStreamError) {
        throw streamError;
      }

      if (this.abortSignal?.aborted) {
        throw agentAbortReason(this.abortSignal);
      }

      if (
        this.requiresResponse &&
        !this._responseToolFired &&
        !reportErrorCompleted
      ) {
        const lastRejection: ResponseRejection | undefined = this
          .responseValidationError
          ? "validation_rejection"
          : schemaRejected
            ? "schema_rejection"
            : undefined;
        const reason =
          this.responseCorrections >= MAX_RESPONSE_CORRECTIONS
            ? "exhausted_correction"
            : (lastRejection ?? "missing_response");
        const details = {
          reason,
          ...(lastRejection ? { lastRejection } : {}),
          correctionsAttempted: this.responseCorrections,
        } satisfies Omit<
          IncompleteStructuredResponse,
          "status" | "validationErrors"
        >;
        responseLog.warn("Structured response incomplete", {
          sessionId: this.busSessionId,
          ...details,
        });
        if (options?.allowIncomplete) {
          incomplete = true;
          return { status: "incomplete", ...details, validationErrors };
        }
        throw Object.assign(
          new Error("Structured agent ended without a validated response", {
            cause: this.responseValidationError ?? responseError,
          }),
          { sessionId: this.busSessionId },
        );
      }

      if (this.candidateAcceptancePending && !reportErrorCompleted)
        throw new Error("Agent ended without an accepted turn candidate");

      if (this.resolveResult) {
        if (this._responseToolFired) {
          return undefined as TResult;
        }
        return this.resolveResult(this.streamResult);
      }
      return undefined as TResult;
    };

    // One invoke_agent span per execution. The conversation/root id stays
    // stable across the tree while each span identifies its current agent.
    const isSubagent = Boolean(sid);
    const spanLabel = isSubagent
      ? (this.subagentName ?? sid ?? "subagent")
      : this.agentMode;
    const rootSessionId = this._session.id;
    const agentSessionId = this.busSessionId;
    const runSpanAttributes: Record<string, string> = {
      "gen_ai.operation.name": "invoke_agent",
      "gen_ai.agent.id": agentSessionId,
      "gen_ai.agent.name": spanLabel,
      "gen_ai.conversation.id": rootSessionId,
      "session.id": rootSessionId,
      "pensar.session.id": agentSessionId,
      "pensar.root_session.id": rootSessionId,
      ...(!isSubagent ? { "pensar.agent.mode": this.agentMode } : {}),
    };

    const runInSpan = () =>
      getApexTracer().startActiveSpan(
        `invoke_agent ${spanLabel}`,
        { attributes: runSpanAttributes },
        async (span) => {
          // Root runs register so process-exit shutdown can end an
          // in-flight run's span before the final flush.
          if (!isSubagent) registerActiveRootSpan(span);
          // Root-level input/output for trace previews — ONLY under full
          // payload capture (sensitive: objectives can name internal hosts).
          const recordRootIO = !isSubagent && shouldRecordAiPayloads();
          if (recordRootIO && this.userPrompt) {
            span.setAttribute("gen_ai.prompt", this.userPrompt);
          }
          try {
            const result = await runConsume();
            const completedResult =
              result === undefined && this._responseToolFired
                ? this._responseToolResult
                : result;
            if (
              recordRootIO &&
              !incomplete &&
              completedResult !== undefined &&
              completedResult !== null
            ) {
              span.setAttribute(
                "gen_ai.completion",
                safePreview(completedResult),
              );
            }
            return result;
          } catch (err) {
            // Record once, keep the cardinality low, preserve the original.
            span.recordException(err as Error);
            span.setStatus({ code: SpanStatusCode.ERROR });
            span.setAttribute(
              "error.type",
              err instanceof Error ? err.name : "Error",
            );
            if (recordRootIO) {
              span.setAttribute(
                "gen_ai.completion",
                this._responseToolFired
                  ? safePreview(this._responseToolResult)
                  : `Failure: ${err instanceof Error ? err.message : String(err)}`,
              );
            }
            throw err;
          } finally {
            this.onResponseRejected = undefined;
            unregisterActiveRootSpan(span);
            // Ends only after runConsume's finalization (persistence +
            // owned-resource disposal) has settled. Shutdown may have already
            // ended it while that finalization was still in flight.
            if (span.isRecording()) span.end();
          }
        },
      );

    const drain = !isSubagent
      ? runInSpan()
      : withSubagentSessionBaggage(sid, runInSpan);

    // Decouple the result from stream teardown: with a `response` schema, return as soon as it's captured rather than waiting for the stream to close (which can wedge).
    let rejectDrain: ((err: unknown) => void) | undefined;
    this._drainRejection = new Promise<never>((_, reject) => {
      rejectDrain = reject;
    });
    this._drainRejection.catch(() => {});

    // Lets a caller that aborts after capturing the result await the drain's finally (in-flight tool closes) before completing.
    this.drained = drain.then(
      () => {},
      (error) => {
        if (this._responseToolFired) throw error;
      },
    );
    this.drained.catch(() => {});

    // Don't let drain's settle (reject OR resolve) mask an already-captured
    // response; unblock the resolver's streamResult.response wait either way.
    const guardedDrain = drain
      .then((result) => {
        if (this._responseToolFired) {
          rejectDrain?.(new Error("drain resolved"));
          return this.responseCaptured;
        }
        return result;
      })
      .catch((err) => {
        rejectDrain?.(err);
        if (!this._responseToolFired || this.hostManagedTurns) throw err;
        return this.responseCaptured;
      });
    guardedDrain.catch(() => {});

    const result = await (this.hostManagedTurns
      ? guardedDrain
      : Promise.race([guardedDrain, this.responseCaptured]));
    // Free the browser on result capture; the drain can wedge and leak camoufox.
    await this.disconnectOwnedBrowser();
    return result;
  }

  /**
   * Apply one stream part: part-id bookkeeping, lifecycle-tracker updates,
   * and the finish-step close-out emissions. Pure projection of the part
   * onto run state; forwarding to the bus is the caller's job.
   */
  private applyStreamPart(
    chunk: TextStreamPart<ToolSet>,
    ctx: {
      ids: StreamIdContext;
      tracker: ToolLifecycleTracker;
      diagnostics: StreamDiagnostics;
    },
  ): void {
    const { ids, tracker, diagnostics } = ctx;
    const sid = this.subagentId;
    const bus = this.eventBus;
    switch (chunk.type) {
      case "start-step":
        this.streamStepIndex++;
        this.streamTextPartIndex = 0;
        ids.messageId =
          this.streamIdFactory?.({
            kind: "message",
            stepIndex: this.streamStepIndex,
          }) ?? newMessageId();
        this.currentMessageId = ids.messageId;
        ids.textPartId = undefined;
        if (this.pendingCompaction) {
          bus.emit("context-compacted", {
            ...this.pendingCompaction,
            subagentId: sid,
            sessionId: this.busSessionId,
            messageId: ids.messageId,
            partId:
              this.streamIdFactory?.({
                kind: "compaction-part",
                stepIndex: this.streamStepIndex,
              }) ?? newPartId(),
          });
          this.pendingCompaction = null;
        }
        if (this.pendingClears.length > 0) {
          bus.emit("tool-results-cleared", {
            results: this.pendingClears.splice(0),
            subagentId: sid,
            sessionId: this.busSessionId,
            messageId: ids.messageId,
          });
        }
        break;
      case "text-start":
        ids.textPartId =
          this.streamIdFactory?.({
            kind: "text-part",
            stepIndex: this.streamStepIndex,
            textPartIndex: this.streamTextPartIndex,
          }) ?? newPartId();
        this.streamTextPartIndex++;
        break;
      case "text-end":
        ids.textPartId = undefined;
        break;
      case "finish-step": {
        tracker.onStepPersisted();
        const finishReason = (chunk as { finishReason?: string }).finishReason;
        const truncated = finishReason === "length";

        for (const [toolCallId, info] of tracker.toolErrors) {
          diagnostics.logSurfacedToolError({
            toolCallId,
            toolName: info.toolName,
            message: info.message,
            streamedArgChars: (tracker.streamedArgText.get(toolCallId) ?? "")
              .length,
            finishReason,
            truncated,
          });
          bus.emit("tool-result", {
            toolCallId,
            toolName: info.toolName,
            result: {
              type: "error-text",
              value: truncated
                ? `Tool call failed: the model's output was truncated at its max output tokens before the "${info.toolName}" arguments were complete. ${info.message}`
                : `Tool call failed: ${info.message}`,
            },
            sessionId: this.busSessionId,
            subagentId: sid,
            partId: ids.toolPartId?.(toolCallId),
            messageId: ids.messageId,
          });
        }
        tracker.clearToolErrors();

        // Close any call still in flight (args never finalized) so it doesn't render stuck "running".
        for (const [toolCallId, toolName] of tracker.inFlightTools) {
          diagnostics.logClosingInFlightTool({
            toolCallId,
            toolName,
            finishReason,
            truncated,
          });
          // Already-fired response: mark submitted, not "did not complete".
          const result =
            toolName === RESPONSE_TOOL_NAME && this._responseToolFired
              ? { type: "text" as const, value: "Response submitted." }
              : {
                  type: "error-text" as const,
                  value: truncated
                    ? "Tool call did not complete: the model's output was truncated at its max output tokens before the arguments were finalized."
                    : "Tool call did not complete",
                };
          bus.emit("tool-result", {
            toolCallId,
            toolName,
            result,
            sessionId: this.busSessionId,
            subagentId: sid,
            partId: ids.toolPartId?.(toolCallId),
            messageId: ids.messageId,
          });
        }
        tracker.clearInFlight();
        break;
      }
      default:
        // Tool-input/delta, tool-call, tool-error, tool-result → tracker.
        tracker.observePart(chunk);
    }
  }

  /**
   * Finalize a finished (or failed) run: stop diagnostics, dispose the owned
   * shell, surface deferred tool errors, close the interrupted step, and
   * disconnect the owned browser on every path. Returns the first
   * finalization error (or null) — the caller keeps the stream error
   * primary.
   */
  private async finalizeRun(input: {
    tracker: ToolLifecycleTracker;
    diagnostics: StreamDiagnostics;
    ids: StreamIdContext;
    streamError: unknown;
  }): Promise<unknown> {
    const { tracker, diagnostics, ids, streamError } = input;
    const sid = this.subagentId;
    const bus = this.eventBus;

    // Stop the stall watchdog so it never leaks past stream end / throw.
    diagnostics.stop();
    let finalizationError: unknown;
    let hasFinalizationError = false;
    const recordFinalizationError = (error: unknown) => {
      if (hasFinalizationError) return;
      finalizationError = error;
      hasFinalizationError = true;
    };

    try {
      try {
        await this.codeModeRuntime?.dispose();
      } catch (error) {
        recordFinalizationError(error);
      }
      // Dispose first — the 3s kill protocol is awaited, never
      // fire-and-forget: hosts rely on drained before closeout, so an
      // active command must settle (bounded) before finalization continues.
      try {
        this.cancelBackgroundChildren();
        await this.backgroundJobs?.dispose();
        this.unregisterInbox?.();
        await this.disposeOwnedShell();
      } catch (error) {
        recordFinalizationError(error);
      }
      // Stop this agent's callback listeners (each outcome independent;
      // the seam clears the abort signal so cleanup still runs post-abort).
      try {
        const outcomes = await this.callbackListeners.stopAll();
        const failed = outcomes.find((o) => o.error);
        if (failed) {
          recordFinalizationError(
            new Error(
              `callback listener cleanup failed for ${failed.jobId}: ${failed.error}`,
            ),
          );
        }
      } catch (error) {
        recordFinalizationError(error);
      }
      try {
        await this.toolRecorder?.flush();
      } catch (error) {
        recordFinalizationError(error);
      }
      // Flush after disposal: surfaces the latched step-commit failure (the
      // SDK swallows onStepFinish errors) without skipping owned cleanup.
      if (this.contextRecorder) {
        try {
          await this.contextRecorder.flush();
        } catch (error) {
          recordFinalizationError(error);
        }
      }
      // Flush tool-errors that never reached a finish-step into the snapshot.
      for (const [toolCallId, info] of tracker.flushToolErrorsToResults()) {
        const result = {
          type: "error-text" as const,
          value: `Tool call failed: ${info.message}`,
        };
        try {
          bus.emit("tool-result", {
            toolCallId,
            toolName: info.toolName,
            result,
            sessionId: this.busSessionId,
            subagentId: sid,
            partId: ids.toolPartId?.(toolCallId),
            messageId: ids.messageId,
          });
        } catch (error) {
          recordFinalizationError(error);
        }
      }
      // Snapshot unpersisted step state: open tools get synthetic closes,
      // completed/errored results get written.
      if (tracker.hasUnpersistedState()) {
        const failure =
          streamError ??
          (this.abortSignal?.aborted
            ? agentAbortReason(this.abortSignal)
            : undefined);
        const reason =
          failure instanceof Error && failure.message
            ? failure.message
            : failure !== undefined
              ? String(failure)
              : "Stream terminated unexpectedly";
        try {
          await this.finalizeInterruptedStep({
            snapshot: tracker.snapshot(),
            reason,
            partIdFor: ids.toolPartId,
            messageId: ids.messageId,
          });
        } catch (error) {
          recordFinalizationError(error);
        }
      }
    } catch (error) {
      recordFinalizationError(error);
    } finally {
      // Tear down the Chromium child process we own. Without this, a
      // naturally-finishing agent leaks its Playwright MCP browser — over a
      // long single-process scan (many endpoints) the leaked Chromium
      // processes exhaust memory and OOM the run. disconnect() force-kills
      // and never hangs, so awaiting here is safe.
      await this.disconnectOwnedBrowser();
      // A continuation reads the event log once the run has drained, so every event must be on disk by then.
      await this.writer.waitForPendingWrites();
      this.plan?.dispose();
      try {
        this.writer.throwIfEventsLost();
      } catch (error) {
        recordFinalizationError(error);
      }
    }
    return hasFinalizationError ? finalizationError : null;
  }

  // ---------------------------------------------------------------------------
  // Owned-resource disposal — explicit idempotent operations; the
  // finalization path and host teardown (abortAndDrain) coordinate them
  // without knowing the shell/browser implementations.
  // ---------------------------------------------------------------------------

  /**
   * Disposes the owned per-command executor exactly once; safe to call from
   * multiple teardown paths. Returns the same cached barrier on repeat
   * calls; the barrier resolves once a killed invocation's bounded
   * termination protocol has settled, so closeout never races an active
   * command.
   */
  disposeOwnedShell(): Promise<void> {
    if (this.shellDisposed) {
      return this.shellDisposeBarrier ?? Promise.resolve();
    }
    this.shellDisposed = true;
    this.shellDisposeBarrier =
      this.commandShell?.dispose() ?? Promise.resolve();
    return this.shellDisposeBarrier;
  }

  private backgroundChildren(): LiveChild[] {
    return (this.spawner.liveChildren?.(this.busSessionId) ?? []).filter(
      (c) => !c.blocking,
    );
  }

  /** Why a run-ending call must wait, or undefined to accept it. The last step is never refused: its children are stopped instead. */
  private async refuseRunEnd(
    toolName: string,
  ): Promise<{ success: false; message: string } | undefined> {
    const [before, then] =
      toolName === RESPONSE_TOOL_NAME
        ? ["giving your response", "give your response"]
        : [`calling ${toolName}`, `call ${toolName}`];
    const inbox = this.inbox;
    if (!inbox) return undefined;
    if (this.onFinalStep) {
      await this.stopBackgroundChildren();
      return undefined;
    }
    const queued = await inbox.drain({ wait: false, mode: "all" });
    if (queued.length) {
      this.heldInbound.push(...queued);
      return {
        success: false,
        message: `${queued.length} queued message${queued.length === 1 ? "" : "s"} arrived; read ${queued.length === 1 ? "it" : "them"} before ${before}.`,
      };
    }
    const running = this.backgroundChildren();
    if (!running.length) return undefined;
    return {
      success: false,
      message: `Background agents you started are still running: ${running.map((c) => (c.name ? `${c.name} (${c.childId})` : c.childId)).join(", ")}. Wait for their completions, which arrive as messages (end with a brief waiting message; do not sleep or poll), or stop them with stop_agent. Then ${then}.`,
    };
  }

  /** The last step's response cannot be refused, so children still running are stopped as stop_agent would. */
  private async stopBackgroundChildren(): Promise<void> {
    const running = this.backgroundChildren();
    if (!running.length) return;
    mlog.warn("Stopping background subagents still running at the last step", {
      sessionId: this.busSessionId,
      subagentIds: running.map((c) => c.childId),
    });
    const { stop } = this.spawner;
    if (!stop) {
      this.spawner.cancelLive?.(this.busSessionId);
      return;
    }
    await Promise.all(
      running.map((c) =>
        stop.call(this.spawner, this.busSessionId, c.childId, "parent"),
      ),
    );
  }

  /** A child still live at finalization has no one left to deliver its completion to. */
  private cancelBackgroundChildren(): void {
    const cancelled = this.spawner.cancelLive?.(this.busSessionId) ?? [];
    if (cancelled.length === 0) return;
    mlog.warn("Cancelled background subagents still running at finalization", {
      sessionId: this.busSessionId,
      subagentIds: cancelled.map((child) => child.childId),
    });
  }

  private deliver(inbound: readonly InboundMessage[]): ModelMessage[] {
    if (inbound.length) this.inbox?.delivered?.(inbound.map((m) => m.id));
    return inbound.map((message) => {
      this.eventBus.emit("message-delivered", {
        message,
        subagentId: this.subagentId,
        sessionId: this.busSessionId,
      });
      return toModelMessage(message);
    });
  }

  /** Force-kills the owned Chromium child process exactly once; safe to call from multiple teardown paths. */
  private async disconnectOwnedBrowser(): Promise<void> {
    if (this.browserDisconnected) return;
    if (!this.ownsBrowserSession || !this.browserSession) return;
    this.browserDisconnected = true;
    await this.browserSession.disconnect().catch(() => {});
  }

  /** Ends the model step in flight so a promoted message is read now; see {@link StepInterrupt}. */
  interrupt(): boolean {
    return this.stepInterrupt.interrupt();
  }

  /** True when this run's last save of its history failed or an event missed its log, so what it saved is behind. */
  get historySaveFailed(): boolean {
    return this.writer.lastWriteFailed || this.writer.eventsLost;
  }

  /**
   * Idempotent teardown for hosts that abort before `consume()` settles
   * (Console `settleOnAbort` on timeout/pause). Force-disconnects the owned
   * browser, awaits the shell's bounded kill barrier, then awaits the drain
   * so owned work settles before the host starts closeout.
   */
  async abortAndDrain(): Promise<void> {
    await this.codeModeRuntime?.dispose();
    await this.disconnectOwnedBrowser();
    this.cancelBackgroundChildren();
    await this.backgroundJobs?.dispose();
    this.unregisterInbox?.();
    await this.disposeOwnedShell().catch(() => {});
    await this.callbackListeners.stopAll().catch(() => {});
    await this.drained.catch(() => {});
    this.plan?.dispose();
  }

  /**
   * Promise that resolves to the final response metadata once the stream
   * has been fully consumed. Await this *after* iterating the stream.
   */
  get response() {
    return this.streamReady().then(() => this.streamResult.response);
  }
}

// These tools pause the agent and surface their own UI to the operator.
// Gating them through the approval gate would double-prompt.
const AGENT_PAUSE_TOOLS = new Set<string>([ASK_USER_QUESTIONS_TOOL_NAME]);

function wrapToolsWithApprovalGate(
  tools: ToolSet,
  gate: ApprovalGate,
  exemptToolNames?: Set<string>,
): ToolSet {
  const wrapped: ToolSet = {};

  for (const [name, coreTool] of Object.entries(tools)) {
    if (exemptToolNames?.has(name)) {
      wrapped[name] = coreTool;
      continue;
    }

    // biome-ignore lint/suspicious/noExplicitAny: ai-sdk CoreTool is a discriminated union that requires runtime narrowing for the approval gate wrapper.
    const t = coreTool as any;

    if (!t.execute) {
      wrapped[name] = coreTool;
      continue;
    }

    const originalExecute = t.execute;

    wrapped[name] = {
      ...t,
      // biome-ignore lint/suspicious/noExplicitAny: ai-sdk tool execute receives an opaque ExecuteContext we don't need to narrow.
      execute: async (args: Record<string, unknown>, options: any) => {
        const toolCallId =
          options?.toolCallId ??
          args.toolCallId ??
          `tc_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;

        const approvalSignal: AbortSignal | undefined = options?.abortSignal;
        log.debug(`${name} (${toolCallId}): checking`);
        const cancelApproval = () => {
          for (const pending of gate.getPendingApprovals()) {
            if (pending.toolCallId === String(toolCallId))
              gate.deny(pending.id);
          }
        };
        try {
          approvalSignal?.throwIfAborted();
          approvalSignal?.addEventListener("abort", cancelApproval, {
            once: true,
          });
          await gate.check(name, String(toolCallId), args);
        } catch (err) {
          if (err instanceof ApprovalDeniedError) {
            log.debug(`${name} (${toolCallId}): denied`);
            return { blocked: true, reason: "Denied by operator" };
          }
          throw err;
        } finally {
          approvalSignal?.removeEventListener("abort", cancelApproval);
        }
        log.debug(`${name} (${toolCallId}): approved, executing`);

        approvalSignal?.throwIfAborted();
        const result = await originalExecute(args, options);
        log.debug(`${name} (${toolCallId}): execute finished`);
        return result;
      },
    };
  }

  return wrapped;
}

/** Bounded, crash-safe JSON preview of a run result for span output. */
function safePreview(value: unknown): string {
  try {
    const text = JSON.stringify(value);
    return text === undefined ? String(value) : text.slice(0, 2000);
  } catch {
    return "[unserializable result]";
  }
}

/** The caller's secret values and the connector credentials, so shell output and connector results scrub both. */
function runSecretValues(
  input: Pick<OffensiveSecurityAgentInput, "secretValues" | "connectorTools">,
): string[] | undefined {
  const fromConnectors = input.connectorTools?.secretValues ?? [];
  if (fromConnectors.length === 0) return input.secretValues;
  return [...new Set([...(input.secretValues ?? []), ...fromConnectors])];
}
