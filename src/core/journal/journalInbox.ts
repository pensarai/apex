import type { AgentInbox, InboundMessage } from "../harness/inbox";
import type { TaskJournalStore } from "./store";
import type { JournalParticipant, ReducedReviewRequest } from "./types";

const MAX_NOTICE_REQUESTS = 20;

function formatNoticeText(
  runId: string,
  latestSequence: number,
  requests: readonly ReducedReviewRequest[],
): string {
  const shown = requests.slice(0, MAX_NOTICE_REQUESTS);
  const lines = [
    `Task journal review queue for run ${runId} (through event ${latestSequence}): ${requests.length} actionable request(s).`,
  ];
  for (const req of shown) {
    const refs =
      req.evidenceRefs.length > 0
        ? ` | refs: ${req.evidenceRefs.map((r) => `${r.kind}:${r.id}`).join(", ")}`
        : "";
    lines.push(
      `- [${req.requestId} rev ${req.requestRevision}] objectives=${req.affectedObjectiveIds.join(",")} | ${req.reason} | needed: ${req.neededDecision}${refs}`,
    );
  }
  if (requests.length > shown.length) {
    lines.push(
      `... ${requests.length - shown.length} additional request(s) omitted; call read_task_journal for the full list.`,
    );
  }
  return lines.join("\n");
}

export function wrapInboxWithJournalNotices(options: {
  inbox: AgentInbox;
  store: TaskJournalStore;
  runId: string;
  recipient: JournalParticipant;
  notificationsEnabled?: boolean;
}): AgentInbox & {
  flushPendingAcknowledgements(): Promise<void>;
} {
  const { inbox, store, runId, recipient } = options;
  const notificationsEnabled = options.notificationsEnabled ?? false;
  const deliveredSequences = new Map<string, number>();
  const pendingAcks: Promise<void>[] = [];

  return {
    push: inbox.push ? (message) => inbox.push?.(message) : undefined,

    delivered(ids) {
      const passthroughIds: string[] = [];
      for (const id of ids) {
        const seq = deliveredSequences.get(id);
        if (seq !== undefined) {
          deliveredSequences.delete(id);
          pendingAcks.push(
            store
              .acknowledgeNotice(runId, recipient, seq)
              .then(() => undefined),
          );
        } else {
          passthroughIds.push(id);
        }
      }
      if (passthroughIds.length > 0) {
        inbox.delivered?.(passthroughIds);
      }
    },

    async flushPendingAcknowledgements() {
      const batch = pendingAcks.splice(0);
      await Promise.all(batch);
    },

    async drain(opts) {
      const baseMessages = await inbox.drain(opts);
      if (!notificationsEnabled) return baseMessages;

      const notice = await store.peekPendingNotice(runId, recipient);
      if (!notice.pending || notice.actionableRequests.length === 0) {
        return baseMessages;
      }

      const id = `journal-notice:${runId}:${notice.latestSequence}`;
      deliveredSequences.set(id, notice.latestSequence);
      const message: InboundMessage = {
        id,
        origin: "system",
        createdAt: new Date().toISOString(),
        delivery: "steer",
        text: formatNoticeText(
          runId,
          notice.latestSequence,
          notice.actionableRequests,
        ),
      };
      return [...baseMessages, message];
    },
  };
}
