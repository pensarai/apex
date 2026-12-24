import type { ToolResultPart } from "ai";
import type { AgentEventBus, AgentEventMap } from "../eventBus";

/** The bus events a run's harness trackers read. */
export const RECORDED_EVENT_NAMES = [
  "tool-call-complete",
  "tool-result",
  "message-delivered",
] as const;

export type RecordedEventName = (typeof RECORDED_EVENT_NAMES)[number];

/**
 * One event as a run's bus carried it. A continued run replays its earlier
 * executions' events through the handlers its trackers use live.
 * @public Console builds these from a session tree for a continued run.
 */
export type RecordedEvent = {
  [K in RecordedEventName]: {
    event: K;
    payload: AgentEventMap[K];
    modelOutput?: ToolResultPart["output"];
    inputDigest?: string;
  };
}[RecordedEventName];

type Handlers = {
  [K in RecordedEventName]?: (payload: AgentEventMap[K]) => void;
};

/** Sends `recorded` through `handlers` in order, then subscribes them; returns the unsubscribe. */
export function replayThenSubscribe(
  bus: AgentEventBus,
  handlers: Handlers,
  recorded: readonly RecordedEvent[] = [],
): () => void {
  for (const { event, payload } of recorded)
    (handlers[event] as ((p: typeof payload) => void) | undefined)?.(payload);
  for (const name of RECORDED_EVENT_NAMES) {
    const handler = handlers[name];
    if (handler) bus.on(name, handler as never);
  }
  return () => {
    for (const name of RECORDED_EVENT_NAMES) {
      const handler = handlers[name];
      if (handler) bus.off(name, handler as never);
    }
  };
}
