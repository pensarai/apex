import type { AgentEventBus, AgentEventMap } from "../eventBus";
import { type RecordedEvent, replayThenSubscribe } from "./recordedEvents";

/** One tool call an agent made, as its event bus reported the result. */
export interface ToolCallRecord {
  toolCallId: string;
  toolName: string;
  /** The result's own `success` flag, when it has one. */
  success?: boolean;
  /** The result's own numeric `status` (an HTTP status for HTTP tools), when it has one. */
  status?: number;
  /** For an HTTP call: whether the whole response arrived (its `capture.complete`). */
  complete?: boolean;
  /** For a call that ran a subagent and returned its objective results: whether one is a completed "not-vulnerable". */
  settlesNegative?: boolean;
  /** The recon artifact the call wrote, relative to the artifacts root. */
  artifact?: string;
  /** A restored call whose saved result kept only a preview, so what it returned is not known. */
  unavailable?: boolean;
}

export interface ToolCallLog {
  list(): readonly ToolCallRecord[];
  /** Stops listening; `list` stays readable. */
  dispose(): void;
}

/**
 * Records every tool call one agent made from its `tool-result` events, so a
 * hook can check that an answer cites calls the agent actually made. A call
 * that threw reports an error result and is recorded as failed. Results from
 * the agent's own children are skipped when `subagentId` is given. `recorded`
 * replays a continued run's earlier events through the same handler.
 */
export function trackToolCalls(
  bus: AgentEventBus,
  subagentId?: string,
  recorded: readonly RecordedEvent[] = [],
): ToolCallLog {
  const calls = new Map<string, ToolCallRecord>();
  const onResult = (event: AgentEventMap["tool-result"]) => {
    if (subagentId && event.subagentId && event.subagentId !== subagentId)
      return;
    const result =
      typeof event.result === "object" && event.result !== null
        ? (event.result as {
            success?: unknown;
            status?: unknown;
            type?: unknown;
            objectiveResults?: unknown;
            capture?: { complete?: unknown };
            unavailable?: unknown;
            artifact?: unknown;
          })
        : {};
    const threw = result.type === "error-text" || result.type === "error-json";
    calls.set(event.toolCallId, {
      toolCallId: event.toolCallId,
      toolName: event.toolName,
      ...(threw
        ? { success: false }
        : typeof result.success === "boolean"
          ? { success: result.success }
          : {}),
      ...(typeof result.status === "number" ? { status: result.status } : {}),
      ...(result.unavailable === true ? { unavailable: true } : {}),
      ...(typeof result.artifact === "string"
        ? { artifact: result.artifact }
        : {}),
      ...(typeof result.capture?.complete === "boolean"
        ? { complete: result.capture.complete }
        : {}),
      ...(Array.isArray(result.objectiveResults)
        ? {
            settlesNegative: result.objectiveResults.some(
              (item: { verdict?: unknown; completed?: unknown } | null) =>
                item?.verdict === "not-vulnerable" && item.completed === true,
            ),
          }
        : {}),
    });
  };
  const dispose = replayThenSubscribe(
    bus,
    { "tool-result": onResult },
    recorded,
  );
  return { list: () => [...calls.values()], dispose };
}
