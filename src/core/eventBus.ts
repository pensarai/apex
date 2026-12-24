import { EventEmitter } from "node:events";
import type { ProviderMetadata, TextStreamPart, ToolSet } from "ai";
import type { VerificationDecision } from "./findings/verification";
import type { OllamaModelLoadEvent } from "./ollama";

export type PendingModelLoad = Pick<
  AgentEventMap["model-loading"],
  "model" | "firstTokenStartedAt"
>;

export type BackgroundJobState = {
  jobId: string;
  command: string;
  toolName?: "document_vulnerability";
  success?: boolean;
  verdict?: "accepted" | "rejected" | "duplicate";
  verificationDecision?: VerificationDecision;
  status: "running" | "completed";
  startedAt: number;
  finishedAt?: number;
  stdout: string;
  stderr: string;
  exitCode?: number;
  error?: string;
  subagentId?: string;
};

/**
 * Typed event map for the agent event bus.
 *
 * Events mirror the AI SDK's `TextStreamPart` types, plus native identity
 * (`sessionId`/`messageId`/`partId`) for routing without inference.
 * `subagentId` is kept as a backward-compatible alias of `sessionId`.
 * Lifecycle events (`subagent-spawn`, `subagent-complete`) and side-channel
 * events (`command-output`, `error`) round out the map.
 */
export type AgentEventMap = {
  "model-loading": Omit<OllamaModelLoadEvent, "status"> & {
    status: OllamaModelLoadEvent["status"] | "finished";
    firstTokenStartedAt?: number;
    subagentId?: string;
    sessionId?: string;
  };
  "text-delta": {
    text: string;
    subagentId?: string;
    sessionId?: string;
    messageId?: string;
    partId?: string;
  };
  /**
   * Extended-thinking / reasoning output streamed incrementally. Mirrors
   * `text-delta` but carries the model's reasoning tokens (Anthropic
   * extended thinking, OpenAI reasoning) so consumers can surface a
   * "thinking" indicator instead of appearing to hang between tool calls.
   */
  "reasoning-delta": {
    text: string;
    subagentId?: string;
    sessionId?: string;
    messageId?: string;
    providerMetadata?: ProviderMetadata;
  };
  /** A reasoning block opened. Lets consumers time the thinking window. */
  "reasoning-start": {
    subagentId?: string;
    sessionId?: string;
    messageId?: string;
    providerMetadata?: ProviderMetadata;
  };
  /**
   * A reasoning block closed. Paired with `reasoning-start` to derive duration.
   * The block's `providerMetadata` (signature, redacted data) is the last one any
   * of its events carried, as the AI SDK records it for replay.
   */
  "reasoning-end": {
    subagentId?: string;
    sessionId?: string;
    messageId?: string;
    providerMetadata?: ProviderMetadata;
  };
  "tool-call-start": {
    toolCallId: string;
    toolName: string;
    subagentId?: string;
    sessionId?: string;
    messageId?: string;
    partId?: string;
  };
  "tool-call-delta": {
    toolCallId: string;
    argsTextDelta: string;
    subagentId?: string;
    sessionId?: string;
    messageId?: string;
    partId?: string;
  };
  "tool-call-complete": {
    toolCallId: string;
    toolName: string;
    args: unknown;
    subagentId?: string;
    sessionId?: string;
    messageId?: string;
    partId?: string;
  };
  "tool-result": {
    toolCallId: string;
    toolName: string;
    result: unknown;
    subagentId?: string;
    sessionId?: string;
    messageId?: string;
    partId?: string;
  };
  /** A tool call is held until the caller answers `approvalId`. */
  "tool-approval-request": {
    toolCallId: string;
    approvalId: string;
    toolName: string;
    input: unknown;
    subagentId?: string;
    sessionId?: string;
    messageId?: string;
    partId?: string;
  };
  /** A held tool call was denied, so it will not execute. */
  "tool-output-denied": {
    toolCallId: string;
    toolName: string;
    subagentId?: string;
    sessionId?: string;
    messageId?: string;
    partId?: string;
  };
  "subagent-spawn": {
    subagentId: string;
    /** The spawned child's own session id (`ses_…`). */
    sessionId?: string;
    name?: string;
    input: unknown;
    /** Omitted means top-level. Auto-populated by {@link AgentEventBus.attachChild}. */
    parentSubagentId?: string;
    /** Parent agent's session id (`ses_…`). Auto-populated by {@link AgentEventBus.attachChild}. */
    parentSessionId?: string;
    /** AI SDK tool call that launched this child, when the spawner was given one. */
    parentToolCallId?: string;
  };
  "subagent-complete": {
    subagentId: string;
    /** The completed child's own session id (`ses_…`). */
    sessionId?: string;
    status: "completed" | "failed";
    /** Set when its parent or a user stopped the child; `status` is then `failed`. */
    stopped?: true;
    /** Omitted means top-level. Auto-populated by {@link AgentEventBus.attachChild}. */
    parentSubagentId?: string;
    /** Parent agent's session id (`ses_…`). Auto-populated by {@link AgentEventBus.attachChild}. */
    parentSessionId?: string;
  };
  "workflow-phase-start": {
    phase: "discovery" | "pentesting" | "reporting";
    label: string;
    metadata?: Record<string, unknown>;
  };
  "workflow-phase-complete": {
    phase: "discovery" | "pentesting" | "reporting";
    summary: Record<string, unknown>;
  };
  "app-analysis-progress": {
    totalApps: number;
    completedApps: number;
    appName?: string;
  };
  "step-finish": {
    messages: unknown[];
    subagentId?: string;
    sessionId?: string;
    /** The assistant message (`msg_…`) that just closed this step. */
    messageId?: string;
  };
  /**
   * The model continued from a context reset; `messageId` is the first step
   * after it. Emitted once per reset, and only once the model resumed.
   */
  "context-compacted": {
    kind: "summary" | "reset";
    summary: string;
    /** Approved/denied calls replayed verbatim after the reset. */
    pinnedToolCallIds: string[];
    /** The user message sent in place of the dropped history; absent from compactions recorded before it was kept. */
    prompt?: string;
    /** Whether the restart resent the latest user message after the prompt; absent from compactions recorded before it was kept. */
    replayedLatestUser?: boolean;
    subagentId?: string;
    sessionId?: string;
    messageId?: string;
    partId?: string;
  };
  /** Tool results cleared to free context from this step on, with the text the model was sent in their place. */
  "tool-results-cleared": {
    results: { toolCallId: string; value: string }[];
    subagentId?: string;
    sessionId?: string;
    messageId?: string;
  };
  "background-job": BackgroundJobState;
  "background-finding-documented": {
    toolCallId: string;
    output: {
      success: true;
      finding: Record<string, unknown>;
      filepath: string;
    };
  };
  "command-output": { data: string; subagentId?: string };
  /** Emitted once when the stream is created, including runs initialized from message history. */
  "system-prompt": {
    system: string;
    subagentId?: string;
    sessionId?: string;
  };
  /** A fresh run's first user turn and system prompt, exactly as the model receives them; a continued run has none. */
  "run-prompt": {
    text: string;
    system: string;
    /** `system` without run-specific sections, as the trace records it; keep it to continue the run. */
    traceSystem?: string;
    /** What the caller's supplied context put in `system`, without its text. */
    suppliedContext?: import("./harness/suppliedContext").SuppliedContextReceipt;
    subagentId?: string;
    sessionId?: string;
    messageId?: string;
    partId?: string;
  };
  /** The loop handed an inbound message to the model. */
  "message-delivered": {
    message: import("./harness/inbox").InboundMessage;
    subagentId?: string;
    sessionId?: string;
  };
  error: { error: unknown; subagentId?: string };
  "trace-record": {
    record: import("./harness/trace").TraceRecord;
    subagentId?: string;
  };
};

/**
 * Per-event decision used by {@link AgentEventBus.attachChild}.
 *
 * - `"forward"` — the event may originate inside a subagent; bubble it to the
 *   parent bus so parent-side consumers (W&B uploader, dashboard buffers,
 *   future persistence/metrics layers) receive it.
 * - `"parent-only"` — the event is emitted only by orchestrator-level workflow
 *   code on the parent bus; if it ever appears on a child bus, drop it on the
 *   floor rather than re-emit on the parent (which would either be dead code
 *   or, worse, a double-fire).
 *
 * The map type below is `{ readonly [K in keyof AgentEventMap]: ... }`, so
 * adding a new event to {@link AgentEventMap} without an explicit policy
 * entry is a TypeScript compile error. This invariant is the long-term
 * safety net: hand-curated allowlists silently omit events; an exhaustive
 * mapped type cannot.
 */
type ChildForwardPolicy = "forward" | "parent-only";

const CHILD_BUS_FORWARD_POLICY: {
  readonly [K in keyof AgentEventMap]: ChildForwardPolicy;
} = {
  "model-loading": "forward",
  "text-delta": "forward",
  "reasoning-delta": "forward",
  "reasoning-start": "forward",
  "reasoning-end": "forward",
  "tool-call-start": "forward",
  "tool-call-delta": "forward",
  "tool-call-complete": "forward",
  "tool-result": "forward",
  "tool-approval-request": "forward",
  "tool-output-denied": "forward",
  "subagent-spawn": "forward",
  "subagent-complete": "forward",
  "step-finish": "forward",
  "context-compacted": "forward",
  "tool-results-cleared": "forward",
  "background-job": "forward",
  "background-finding-documented": "forward",
  "command-output": "forward",
  "system-prompt": "forward",
  "run-prompt": "forward",
  "message-delivered": "forward",
  error: "forward",
  "trace-record": "forward",
  // Emitted only by orchestrator workflow code (pentest.ts,
  // whiteboxAttackSurface.ts) on the parent bus directly. If a future change
  // makes any of these subagent-emitted, flip the value here deliberately.
  "workflow-phase-start": "parent-only",
  "workflow-phase-complete": "parent-only",
  "app-analysis-progress": "parent-only",
};

const CHILD_BUS_FORWARDED_EVENTS = (
  Object.keys(CHILD_BUS_FORWARD_POLICY) as (keyof AgentEventMap)[]
).filter((key) => CHILD_BUS_FORWARD_POLICY[key] === "forward");

/**
 * Centralized, typed event bus for agent streaming output.
 *
 * Replaces the callback-based `ConsumeCallbacks` / `SubagentConsumeCallbacks`
 * pattern with a publish-subscribe model.  Multiple consumers (TUI rendering,
 * DB persistence, metrics, logging) subscribe independently.
 *
 * Usage:
 * ```ts
 * const bus = new AgentEventBus();
 * bus.on("text-delta", (e) => process.stdout.write(e.text));
 * bus.on("tool-call-complete", (e) => console.log(`→ ${e.toolName}`));
 * await agent.consume();
 * ```
 */
export class AgentEventBus {
  private readonly emitter = new EventEmitter();

  constructor() {
    this.emitter.setMaxListeners(50);
  }

  on<K extends keyof AgentEventMap>(
    event: K,
    handler: (payload: AgentEventMap[K]) => void,
  ): this {
    this.emitter.on(event, handler);
    return this;
  }

  once<K extends keyof AgentEventMap>(
    event: K,
    handler: (payload: AgentEventMap[K]) => void,
  ): this {
    this.emitter.once(event, handler);
    return this;
  }

  off<K extends keyof AgentEventMap>(
    event: K,
    handler: (payload: AgentEventMap[K]) => void,
  ): this {
    this.emitter.off(event, handler);
    return this;
  }

  emit<K extends keyof AgentEventMap>(
    event: K,
    payload: AgentEventMap[K],
  ): boolean {
    return this.emitter.emit(event, payload);
  }

  removeAllListeners(event?: keyof AgentEventMap): this {
    if (event) {
      this.emitter.removeAllListeners(event);
    } else {
      this.emitter.removeAllListeners();
    }
    return this;
  }

  /**
   * Forward selected events from a child bus to a parent bus, stamping
   * `sessionId`/`subagentId` (and `parentSessionId`/`parentSubagentId`
   * for lifecycle events) so the parent's routing works without inference.
   */
  static attachChild(
    child: AgentEventBus,
    parent: AgentEventBus | undefined,
    childSessionId: string,
  ): void {
    if (!parent) return;
    for (const key of CHILD_BUS_FORWARDED_EVENTS) {
      // Re-bind so the handler's payload type tracks `key` as a single K —
      // without this, the union of payload shapes is too wide for `emit`.
      const forwardKey = key as keyof AgentEventMap;
      child.on(forwardKey, (payload: AgentEventMap[typeof forwardKey]) => {
        const p = payload as Record<string, unknown>;

        const isLifecycle =
          forwardKey === "subagent-spawn" || forwardKey === "subagent-complete";

        if (isLifecycle) {
          // Nested subagent case: childSessionId becomes the grandchild's parent id.
          const next: Record<string, unknown> = { ...p };
          if (!p.parentSubagentId) next.parentSubagentId = childSessionId;
          if (!p.parentSessionId) next.parentSessionId = childSessionId;
          parent.emit(forwardKey, next as never);
          return;
        }

        const next: Record<string, unknown> = { ...p };
        if (!p.subagentId) next.subagentId = childSessionId;
        if (!p.sessionId) next.sessionId = childSessionId;
        parent.emit(forwardKey, next as never);
      });
    }
  }

  /**
   * Emit the appropriate bus event for an AI SDK `fullStream` chunk.
   *
   * Maps Vercel AI SDK `TextStreamPart` types to `AgentEventMap` keys:
   *   text-delta        → text-delta
   *   reasoning-start   → reasoning-start
   *   reasoning-delta   → reasoning-delta
   *   reasoning-end     → reasoning-end
   *   tool-input-start  → tool-call-start
   *   tool-input-delta  → tool-call-delta
   *   tool-call         → tool-call-complete
   *   tool-result       → tool-result
   *   tool-approval-request → tool-approval-request
   *   tool-output-denied    → tool-output-denied
   *   error             → error
   *
   * `ids` accepts a bare `subagentId` string for backward compatibility, or
   * a {@link StreamIdContext} to also stamp `sessionId`/`messageId`/`partId`.
   */
  emitStreamPart(
    chunk: TextStreamPart<ToolSet>,
    ids?: string | StreamIdContext,
  ): void {
    const ctx: StreamIdContext =
      typeof ids === "string" ? { subagentId: ids } : (ids ?? {});
    // No sessionId fallback: subagentId stays undefined for the orchestrator.
    const subagentId = ctx.subagentId;
    const sessionId = ctx.sessionId;
    const messageId = ctx.messageId;

    switch (chunk.type) {
      case "text-delta":
        this.emit("text-delta", {
          text: chunk.text,
          subagentId,
          sessionId,
          messageId,
          partId: ctx.textPartId,
        });
        break;
      case "reasoning-start":
        this.emit("reasoning-start", {
          subagentId,
          sessionId,
          messageId,
          providerMetadata: chunk.providerMetadata,
        });
        break;
      case "reasoning-delta":
        this.emit("reasoning-delta", {
          text: chunk.text,
          subagentId,
          sessionId,
          messageId,
          providerMetadata: chunk.providerMetadata,
        });
        break;
      case "reasoning-end":
        this.emit("reasoning-end", {
          subagentId,
          sessionId,
          messageId,
          providerMetadata: chunk.providerMetadata,
        });
        break;
      case "tool-input-start":
        this.emit("tool-call-start", {
          toolCallId: chunk.id,
          toolName: chunk.toolName,
          subagentId,
          sessionId,
          messageId,
          partId: ctx.toolPartId?.(chunk.id),
        });
        break;
      case "tool-input-delta":
        this.emit("tool-call-delta", {
          toolCallId: chunk.id,
          argsTextDelta: chunk.delta,
          subagentId,
          sessionId,
          messageId,
          partId: ctx.toolPartId?.(chunk.id),
        });
        break;
      case "tool-call": {
        const tc = chunk as {
          toolCallId: string;
          toolName: string;
          input?: unknown;
          args?: unknown;
        };
        this.emit("tool-call-complete", {
          toolCallId: tc.toolCallId,
          toolName: tc.toolName,
          args: tc.args ?? tc.input,
          subagentId,
          sessionId,
          messageId,
          partId: ctx.toolPartId?.(tc.toolCallId),
        });
        break;
      }
      case "tool-result": {
        if (chunk.preliminary) break;
        const tr = chunk as {
          toolCallId: string;
          toolName: string;
          result?: unknown;
          output?: unknown;
        };
        this.emit("tool-result", {
          toolCallId: tr.toolCallId,
          toolName: tr.toolName,
          result: tr.result ?? tr.output,
          subagentId,
          sessionId,
          messageId,
          partId: ctx.toolPartId?.(tr.toolCallId),
        });
        break;
      }
      case "tool-approval-request":
        this.emit("tool-approval-request", {
          toolCallId: chunk.toolCall.toolCallId,
          approvalId: chunk.approvalId,
          toolName: chunk.toolCall.toolName,
          input: chunk.toolCall.input,
          subagentId,
          sessionId,
          messageId,
          partId: ctx.toolPartId?.(chunk.toolCall.toolCallId),
        });
        break;
      case "tool-output-denied":
        this.emit("tool-output-denied", {
          toolCallId: chunk.toolCallId,
          toolName: chunk.toolName,
          subagentId,
          sessionId,
          messageId,
          partId: ctx.toolPartId?.(chunk.toolCallId),
        });
        break;
      case "error":
        this.emit("error", {
          error: (chunk as { type: "error"; error: unknown }).error,
          subagentId,
        });
        break;
    }
  }
}

/**
 * Identity context the emitting agent threads through
 * {@link AgentEventBus.emitStreamPart}.
 */
export interface StreamIdContext {
  /** Legacy multi-agent delineator; equals {@link sessionId} when set. */
  subagentId?: string;
  /** Emitting agent's session id (`ses_…`). */
  sessionId?: string;
  /** Current open assistant message id (`msg_…`) for this step. */
  messageId?: string;
  /** Current text part id (`prt_…`); minted per text run by the agent. */
  textPartId?: string;
  /** Resolves a stable part id (`prt_…`) for a `toolCallId`, minting on first use. */
  toolPartId?: (toolCallId: string) => string;
}
