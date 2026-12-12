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
  store: RunMessageStore;
  hasLiveChildren: () => boolean;
  pollIntervalMs?: number;
}): AgentInbox {
  const { runId, store, hasLiveChildren } = options;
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
      await store.deliverMessages(runId, (m) => isDeliverable(inbound(m), mode))
    ).map(inbound);
    return [
      ...(await local.drain({ wait: false, mode, signal })),
      ...fromStore,
    ];
  };
  return {
    push: (message) => local.push(message),
    async drain(opts) {
      const mode = drainMode(opts);
      for (;;) {
        const out = await take(mode, opts.signal);
        if (
          out.length ||
          !opts.wait ||
          !hasLiveChildren() ||
          opts.signal?.aborted
        )
          return out;
        await new Promise((resolve) => setTimeout(resolve, pollIntervalMs));
      }
    },
  };
}
