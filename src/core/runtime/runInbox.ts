import {
  type AgentInbox,
  type DrainMode,
  drainMode,
  type InboundMessage,
  isDeliverable,
} from "../harness/inbox";
import { InProcessInbox } from "../harness/inProcessInbox";
import type { RunMessage, RunMessageStore } from "./runControlStore";

const DEFAULT_POLL_INTERVAL_MS = 250;

/**
 * A recorded run's inbox: operator messages come from the store (written by
 * another process), in-process pushes such as a background child's completion
 * go through the same local inbox the other hosts use.
 */
export function createRunInbox(options: {
  runId: string;
  attemptId: string;
  store: RunMessageStore;
  hasLiveChildren: () => boolean;
  pollIntervalMs?: number;
}): AgentInbox & {
  /** Ids handed to the model since the last call, for the next context commit to mark delivered. */
  takeDelivered(): string[];
} {
  const { runId, attemptId, store, hasLiveChildren } = options;
  const pollIntervalMs = options.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS;
  const local = new InProcessInbox(hasLiveChildren);
  const inbound = (m: RunMessage): InboundMessage => ({
    id: m.id,
    text: m.text,
    createdAt: m.createdAt,
    delivery: m.delivery,
    origin: "user",
    from: { userId: "operator", name: "the operator" },
  });
  const take = async (mode: DrainMode, signal?: AbortSignal) => {
    const fromStore = (
      await store.claimMessages(runId, attemptId, (m) =>
        isDeliverable(inbound(m), mode),
      )
    ).map(inbound);
    return [
      ...(await local.drain({ wait: false, mode, signal })),
      ...fromStore,
    ];
  };
  const delivered: string[] = [];
  return {
    push: (message) => local.push(message),
    delivered: (ids) => delivered.push(...ids),
    takeDelivered: () => delivered.splice(0),
    async drain(opts) {
      const mode = drainMode(opts);
      for (;;) {
        // Read liveness first: a child that is no longer live has already posted its report.
        const live = hasLiveChildren();
        const out = await take(mode, opts.signal);
        if (out.length || !opts.wait || !live || opts.signal?.aborted)
          return out;
        await new Promise((resolve) => setTimeout(resolve, pollIntervalMs));
      }
    },
  };
}
