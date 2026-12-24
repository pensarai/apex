import type { Dispatch, SetStateAction } from "react";
import type { PendingModelLoad } from "../../../core/eventBus";
import type { PlanSnapshot } from "../../../core/harness/plan";
import {
  loadSessionEvents,
  loadSubagents,
} from "../../../core/session/persistence";
import type { DisplayMessage } from "../agent-display";
// Importing through the shared barrel pulls in opentui/ink-using components
// which reference bun:* in their dep chain — vitest under Node can't resolve
// that. Use the leaf module directly.
import {
  extractStreamableContent,
  tryParsePartialJson,
} from "../shared/message-utils";
import { recordedPlanSnapshot } from "../shared/plan-state";

export type SubagentStatus =
  | "running"
  | "completed"
  | "failed"
  | "stopped"
  | "cancelled";

export type SubagentCounts = Readonly<Record<SubagentStatus | "total", number>>;

export const SUBAGENT_STATUS_ORDER: Record<SubagentStatus, number> = {
  running: 0,
  completed: 1,
  stopped: 2,
  cancelled: 3,
  failed: 4,
};

export interface SubagentSession {
  id: string;
  name: string;
  status: SubagentStatus;
  spawnedAt: Date;
  completedAt?: Date;
  input: unknown;
  messages: DisplayMessage[];
  initialPlan?: PlanSnapshot;
  modelLoading?: PendingModelLoad | null;
  parentToolCallId?: string;
}

/**
 * Load subagent sessions from disk for a resumed session.
 * Reads subagents/*.json + agent-manifest.json and converts to SubagentSession entries.
 */
export function loadSubagentSessionsFromDisk(
  rootPath: string,
): Map<string, SubagentSession> {
  const uiSubagents = loadSubagents(rootPath);
  const map = new Map<string, SubagentSession>();

  for (const sub of uiSubagents) {
    const status: SubagentSession["status"] =
      sub.status === "completed" || sub.status === "failed"
        ? sub.status
        : "cancelled";

    const messages: DisplayMessage[] = sub.messages as DisplayMessage[];

    // Approximate completedAt from the last message timestamp so the hub
    // card shows the actual run duration instead of an ever-increasing
    // elapsed time. All restored sessions are non-running (they come from
    // a prior ended execution).
    const completedAt =
      messages.length > 0
        ? messages[messages.length - 1].createdAt
        : sub.createdAt;

    map.set(sub.id, {
      id: sub.id,
      name: sub.name,
      status,
      spawnedAt: sub.createdAt,
      completedAt,
      input: { target: sub.target },
      initialPlan: recordedPlanSnapshot(
        loadSessionEvents(rootPath, sub.id),
        sub.id,
      ),
      messages,
    });
  }

  return map;
}

type SetState = Dispatch<SetStateAction<Map<string, SubagentSession>>>;

/**
 * External subscribable store for subagent sessions.
 *
 * Bridges imperative updates (from stream handlers) and the SubagentDialog,
 * which is rendered inside a DialogProvider portal and can't receive React
 * prop updates from the dashboard tree. Consumers subscribe via
 * `useSyncExternalStore`.
 */
export interface SubagentStore {
  getSnapshot: () => Map<string, SubagentSession>;
  subscribe: (listener: () => void) => () => void;
  getCountsSnapshot: () => SubagentCounts;
  subscribeCounts: (listener: () => void) => () => void;
  setState: SetState;
}

export function createSubagentStore(): SubagentStore {
  let snapshot: Map<string, SubagentSession> = new Map();
  let counts: SubagentCounts = {
    total: 0,
    running: 0,
    completed: 0,
    failed: 0,
    stopped: 0,
    cancelled: 0,
  };
  const listeners = new Set<() => void>();
  const countListeners = new Set<() => void>();
  const setState: SetState = (action) => {
    const next =
      typeof action === "function"
        ? (
            action as (
              prev: Map<string, SubagentSession>,
            ) => Map<string, SubagentSession>
          )(snapshot)
        : action;
    if (next === snapshot) return;
    const nextCounts = {
      total: next.size,
      running: 0,
      completed: 0,
      failed: 0,
      stopped: 0,
      cancelled: 0,
    };
    for (const session of next.values()) nextCounts[session.status]++;
    const countsChanged =
      counts.total !== nextCounts.total ||
      counts.running !== nextCounts.running ||
      counts.completed !== nextCounts.completed ||
      counts.failed !== nextCounts.failed ||
      counts.stopped !== nextCounts.stopped ||
      counts.cancelled !== nextCounts.cancelled;
    // Both snapshots must be current before either subscription can read them.
    snapshot = next;
    if (countsChanged) counts = nextCounts;
    for (const l of listeners) l();
    if (countsChanged) for (const l of countListeners) l();
  };
  return {
    getSnapshot: () => snapshot,
    subscribe: (l) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    getCountsSnapshot: () => counts,
    subscribeCounts: (l) => {
      countListeners.add(l);
      return () => countListeners.delete(l);
    },
    setState,
  };
}

/**
 * Abort-path transition: mark running subagent sessions cancelled and any
 * in-flight subagent tool messages interrupted. Settled sessions without
 * in-flight tools pass through untouched. Returns the input reference when
 * nothing needed changing.
 */
export function markSubagentsInterrupted(
  prev: Map<string, SubagentSession>,
): Map<string, SubagentSession> {
  let changed = false;
  const next = new Map(prev);
  for (const [id, session] of next) {
    const hasInFlight = session.messages.some(
      (m) =>
        m.role === "tool" &&
        (m.status === "pending" || m.status === "streaming"),
    );
    if (!hasInFlight && session.status !== "running") continue;
    changed = true;
    next.set(id, {
      ...session,
      status: session.status === "running" ? "cancelled" : session.status,
      modelLoading: null,
      messages: session.messages.map((m) =>
        m.role === "tool" &&
        (m.status === "pending" || m.status === "streaming")
          ? { ...m, status: "error" as const, result: "Interrupted" }
          : m,
      ),
    });
  }
  return changed ? next : prev;
}

/**
 * Creates helper functions for managing per-subagent session state.
 *
 * All helpers follow the React `setState(prev => ...)` pattern with
 * immutable updates (new Map + cloned SubagentSession objects).
 */
export function createSubagentSessionHelpers(setState: SetState) {
  // Streaming-delta buffers held outside the message shape so parser scratch
  // never leaks into `args`. Keyed by subagent and toolCallId, since two
  // children can stream the same id; cleared on finalization.
  const toolArgsDeltaBuffers = new Map<string, { accumulated: string }>();
  const bufferKey = (id: string, toolCallId: string) =>
    JSON.stringify([id, toolCallId]);

  const spawnSession = (id: string, name?: string, input?: unknown) => {
    setState((prev) => {
      const next = new Map(prev);
      next.set(id, {
        id,
        name: name ?? id,
        status: "running",
        spawnedAt: new Date(),
        input: input ?? null,
        // A finished child that is continued keeps its transcript.
        messages: prev.get(id)?.messages ?? [],
      });
      return next;
    });
  };

  const appendText = (id: string, text: string) => {
    setState((prev) => {
      const session = prev.get(id);
      if (!session) return prev;

      const messages = [...session.messages];
      const last = messages[messages.length - 1];

      if (last && last.role === "assistant") {
        const content =
          typeof last.content === "string" ? last.content + text : text;
        messages[messages.length - 1] = { ...last, content };
      } else {
        messages.push({
          role: "assistant",
          content: text,
          createdAt: new Date(),
        });
      }

      const next = new Map(prev);
      next.set(id, { ...session, messages });
      return next;
    });
  };

  const addStreamingToolCall = (
    id: string,
    toolCallId: string,
    toolName: string,
  ) => {
    // A reused id starts over rather than append to the earlier call's text.
    toolArgsDeltaBuffers.delete(bufferKey(id, toolCallId));
    setState((prev) => {
      const session = prev.get(id);
      if (!session) return prev;

      const messages: DisplayMessage[] = [
        ...session.messages,
        {
          role: "tool",
          content: toolName,
          createdAt: new Date(),
          toolCallId,
          toolName,
          args: {},
          status: "streaming",
        },
      ];

      const next = new Map(prev);
      next.set(id, { ...session, messages });
      return next;
    });
  };

  const appendToolCallDelta = (
    id: string,
    toolCallId: string,
    argsTextDelta: string,
  ) => {
    const key = bufferKey(id, toolCallId);
    const existing = toolArgsDeltaBuffers.get(key);
    const accumulated = (existing?.accumulated ?? "") + argsTextDelta;
    toolArgsDeltaBuffers.set(key, { accumulated });

    const parsed = tryParsePartialJson(accumulated);
    if (!parsed) return;

    const contentText = extractStreamableContent(parsed);
    const logs = contentText ? contentText.split("\n") : undefined;

    setState((prev) => {
      const session = prev.get(id);
      if (!session) return prev;

      const idx = session.messages.findLastIndex(
        (m) => m.role === "tool" && m.toolCallId === toolCallId,
      );
      if (idx === -1) return prev;

      const messages = [...session.messages];
      messages[idx] = {
        ...messages[idx],
        args: parsed,
        ...(logs && { logs }),
      };

      const next = new Map(prev);
      next.set(id, { ...session, messages });
      return next;
    });
  };

  const addToolCall = (
    id: string,
    toolCallId: string,
    toolName: string,
    args?: Record<string, unknown>,
  ) => {
    toolArgsDeltaBuffers.delete(bufferKey(id, toolCallId));
    setState((prev) => {
      const session = prev.get(id);
      if (!session) return prev;

      const idx = session.messages.findLastIndex(
        (m) => m.role === "tool" && m.toolCallId === toolCallId,
      );

      const messages = [...session.messages];
      if (idx !== -1) {
        messages[idx] = {
          ...messages[idx],
          args,
          logs: undefined,
          status: "pending",
        };
      } else {
        messages.push({
          role: "tool",
          content: toolName,
          createdAt: new Date(),
          toolCallId,
          toolName,
          args,
          status: "pending",
        });
      }

      const next = new Map(prev);
      next.set(id, { ...session, messages });
      return next;
    });
  };

  const updateToolResult = (
    id: string,
    toolCallId: string,
    result: unknown,
  ) => {
    toolArgsDeltaBuffers.delete(bufferKey(id, toolCallId));
    setState((prev) => {
      const session = prev.get(id);
      if (!session) return prev;

      const idx = session.messages.findLastIndex(
        (m) => m.role === "tool" && m.toolCallId === toolCallId,
      );
      if (idx === -1) return prev;

      const messages = [...session.messages];
      messages[idx] = { ...messages[idx], status: "completed", result };

      const next = new Map(prev);
      next.set(id, { ...session, messages });
      return next;
    });
  };

  const setModelLoading = (id: string, model: PendingModelLoad | null) => {
    setState((prev) => {
      const session = prev.get(id);
      if (!session || session.status !== "running") return prev;
      const next = new Map(prev);
      next.set(id, { ...session, modelLoading: model });
      return next;
    });
  };

  const completeSession = (
    id: string,
    status: "completed" | "failed" | "stopped",
  ) => {
    setState((prev) => {
      const session = prev.get(id);
      if (!session) return prev;

      // Tools still in-flight when the session ends never received a
      // tool-result event, so we can't assert they succeeded. Mark as
      // error (with a clear label) so spinners stop and the UI doesn't
      // falsely claim success.
      const messages = session.messages.map((m) =>
        m.role === "tool" &&
        (m.status === "pending" || m.status === "streaming")
          ? {
              ...m,
              status: "error" as const,
              result: m.result ?? "No result recorded",
            }
          : m,
      );

      const next = new Map(prev);
      next.set(id, {
        ...session,
        status,
        modelLoading: null,
        completedAt: new Date(),
        messages,
      });
      return next;
    });
  };

  /** A finished child that reads a new message is running again. */
  const resumeSession = (id: string) => {
    setState((prev) => {
      const session = prev.get(id);
      if (!session || session.status === "running") return prev;
      const next = new Map(prev);
      next.set(id, { ...session, status: "running", completedAt: undefined });
      return next;
    });
  };

  return {
    spawnSession,
    resumeSession,
    appendText,
    addStreamingToolCall,
    appendToolCallDelta,
    addToolCall,
    updateToolResult,
    completeSession,
    setModelLoading,
  };
}
