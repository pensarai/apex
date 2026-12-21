import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import type { AgentInbox, InboundMessage } from "../harness/inbox";
import { createToolsForNames } from "../tools";
import type { ToolContext } from "../tools/types";
import {
  type AdmittedObjective,
  openSqliteTaskJournalStore,
  wrapInboxWithJournalNotices,
} from "./index";

const HOST = { kind: "host", id: "host-1" } as const;
const LEAD = { kind: "lead", id: "lead-1" } as const;
const OPERATOR = { kind: "operator", id: "op-1" } as const;
const WORKER_A = { kind: "worker", id: "worker-a" } as const;

function obj(objectiveId: string, unitIds: string[]): AdmittedObjective {
  return {
    objectiveId,
    title: `Objective ${objectiveId}`,
    acceptanceCriteriaRef: `criteria:${objectiveId}`,
    requiredUnitIds: unitIds,
    policyExclusion: null,
    unitExclusions: {},
    legacyInvalid: false,
  };
}

function withTempDb(fn: (dbPath: string) => Promise<void>) {
  return async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "apex-journal-pr3-"));
    try {
      await fn(path.join(dir, "journal.sqlite"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };
}

function makeMemoryInbox(initial: InboundMessage[] = []): AgentInbox {
  const queue = [...initial];
  return {
    async drain() {
      return queue.splice(0, queue.length);
    },
  };
}

describe("journal bounded views, coalesced inbox notices, closeout, and tools", () => {
  it(
    "groups pending decisions by prerequisite/owner/boundary, sorts by affected required objectives, and paginates changes with a fixed upper bound",
    withTempDb(async (dbPath) => {
      const store = await openSqliteTaskJournalStore(dbPath);
      try {
        await store.admitScope({
          runId: "run-1",
          scopeRevision: "scope-1",
          eventId: "e1",
          caller: HOST,
          objectives: [
            obj("obj-a", ["u-a"]),
            obj("obj-b", ["u-b"]),
            obj("obj-c", ["u-c"]),
            obj("obj-d", ["u-d"]),
          ],
        });

        await store.openReview({
          runId: "run-1",
          scopeRevision: "scope-1",
          eventId: "e2",
          caller: HOST,
          requestId: "req-small",
          prerequisiteId: "opt-flag",
          accessBoundary: "public",
          affectedObjectiveIds: ["obj-d"],
          decisionOwner: LEAD,
          reason: "optional check",
          question: "Check optional objective?",
          neededDecision: "Confirm whether to run",
        });

        await store.openReview({
          runId: "run-1",
          scopeRevision: "scope-1",
          eventId: "e3",
          caller: HOST,
          requestId: "req-big-1",
          prerequisiteId: "mfa-token",
          accessBoundary: "admin-portal",
          affectedObjectiveIds: ["obj-a", "obj-b"],
          decisionOwner: OPERATOR,
          reason: "MFA gate",
          question: "Need MFA code for admin portal",
          neededDecision: "Provide MFA code",
        });

        await store.openReview({
          runId: "run-1",
          scopeRevision: "scope-1",
          eventId: "e4",
          caller: HOST,
          requestId: "req-big-2",
          prerequisiteId: "mfa-token",
          accessBoundary: "admin-portal",
          affectedObjectiveIds: ["obj-b", "obj-c"],
          decisionOwner: OPERATOR,
          reason: "MFA gate",
          question: "Same MFA prerequisite blocks obj-c",
          neededDecision: "Provide MFA code",
        });

        const summary = await store.readSummary("run-1", HOST);
        expect(summary.available).toBe(true);
        if (!summary.available) return;

        expect(summary.operatorDecisions).toHaveLength(1);
        expect(summary.operatorDecisions[0]?.prerequisiteId).toBe("mfa-token");
        expect(summary.operatorDecisions[0]?.affectedRequiredCount).toBe(3);
        expect(summary.operatorDecisions[0]?.requestIds).toEqual([
          "req-big-1",
          "req-big-2",
        ]);
        expect(summary.leadDecisions).toHaveLength(1);
        expect(summary.leadDecisions[0]?.prerequisiteId).toBe("opt-flag");

        const detail = await store.readObjectiveDetail("run-1", HOST, "obj-b");
        expect(detail.available).toBe(true);
        if (detail.available) {
          expect(detail.found).toBe(true);
          expect(detail.reviews.map((r) => r.requestId)).toEqual([
            "req-big-1",
            "req-big-2",
          ]);
        }

        const page1 = await store.readChanges("run-1", HOST, {
          afterSequence: 0,
          upToSequence: 3,
          limit: 2,
        });
        expect(page1.available).toBe(true);
        if (!page1.available) return;
        expect(page1.entries.map((e) => e.sequence)).toEqual([1, 2]);
        expect(page1.hasMore).toBe(true);
        expect(page1.nextCursor).toBe(2);

        const page2 = await store.readChanges("run-1", HOST, {
          afterSequence: page1.nextCursor ?? 0,
          upToSequence: page1.upperBoundSequence,
          limit: 2,
        });
        expect(page2.available).toBe(true);
        if (!page2.available) return;
        expect(page2.entries.map((e) => e.sequence)).toEqual([3]);
        expect(page2.hasMore).toBe(false);
        expect(page2.nextCursor).toBeNull();
      } finally {
        await store.close();
      }
    }),
  );

  it(
    "coalesces pending notices at the inbox boundary, preserves child messages, and does not acknowledge newer arrivals",
    withTempDb(async (dbPath) => {
      const store = await openSqliteTaskJournalStore(dbPath);
      try {
        await store.admitScope({
          runId: "run-2",
          scopeRevision: "scope-1",
          eventId: "e1",
          caller: HOST,
          objectives: [obj("obj-a", ["u-a"]), obj("obj-b", ["u-b"])],
        });

        await store.openReview({
          runId: "run-2",
          scopeRevision: "scope-1",
          eventId: "e2",
          caller: HOST,
          requestId: "req-1",
          prerequisiteId: "creds",
          accessBoundary: "app",
          affectedObjectiveIds: ["obj-a"],
          decisionOwner: LEAD,
          reason: "creds needed",
          question: "First review",
          neededDecision: "Provide creds",
        });

        await store.openReview({
          runId: "run-2",
          scopeRevision: "scope-1",
          eventId: "e3",
          caller: HOST,
          requestId: "req-2",
          prerequisiteId: "creds",
          accessBoundary: "app",
          affectedObjectiveIds: ["obj-b"],
          decisionOwner: LEAD,
          reason: "creds needed",
          question: "Second review",
          neededDecision: "Provide creds",
        });

        const baseInbox = makeMemoryInbox([
          {
            id: "child-done-1",
            origin: "agent",
            from: { sessionId: "worker-a", relation: "child" },
            kind: "message",
            text: "worker-a finished",
            createdAt: new Date().toISOString(),
          },
        ]);

        const wrapped = wrapInboxWithJournalNotices({
          inbox: baseInbox,
          store,
          runId: "run-2",
          recipient: LEAD,
          notificationsEnabled: true,
        });

        const drained = await wrapped.drain({ wait: false });
        // Existing child completion message is preserved alongside one coalesced notice
        expect(drained).toHaveLength(2);
        expect(drained[0]?.id).toBe("child-done-1");
        expect(drained[1]?.origin).toBe("system");
        expect(drained[1]?.text).toContain("req-1");
        expect(drained[1]?.text).toContain("req-2");

        // A newer review arrives before the previous delivery is acknowledged
        await store.openReview({
          runId: "run-2",
          scopeRevision: "scope-1",
          eventId: "e4",
          caller: HOST,
          requestId: "req-3",
          prerequisiteId: "scope",
          accessBoundary: "app",
          affectedObjectiveIds: ["obj-a"],
          decisionOwner: LEAD,
          reason: "scope check",
          question: "Third review arriving during ack",
          neededDecision: "Confirm scope",
        });

        wrapped.delivered?.(drained.map((m) => m.id));
        await wrapped.flushPendingAcknowledgements();

        // Newer change (seq 4) must remain pending because ack was only through seq 3
        const stillPending = await store.peekPendingNotice("run-2", LEAD);
        expect(stillPending.pending).toBe(true);
        expect(stillPending.acknowledgedSequence).toBe(3);
        expect(stillPending.latestSequence).toBe(4);
      } finally {
        await store.close();
      }
    }),
  );

  it(
    "checks closeout reviewedSequence against headSequence atomically",
    withTempDb(async (dbPath) => {
      const store = await openSqliteTaskJournalStore(dbPath);
      try {
        await store.admitScope({
          runId: "run-3",
          scopeRevision: "scope-1",
          eventId: "e1",
          caller: HOST,
          objectives: [obj("obj-a", ["u-a"])],
        });

        await store.recordOutcome({
          runId: "run-3",
          scopeRevision: "scope-1",
          eventId: "e2",
          caller: HOST,
          unitId: "u-a",
          objectiveId: "obj-a",
          verdict: "verified",
          settled: true,
          evidenceRefs: [
            {
              id: "ev-1",
              kind: "verified-artifact",
              label: "verified",
              trusted: true,
            },
          ],
        });

        const stale = await store.checkCloseout("run-3", 1);
        expect(stale.accepted).toBe(false);
        expect(stale.reason).toBe("stale-sequence");
        expect(stale.missedSequences).toBe(1);

        const fresh = await store.checkCloseout("run-3", 2);
        expect(fresh.accepted).toBe(true);
        expect(fresh.reason).toBe("up-to-date");
        expect(fresh.completeRun).toBe(true);
      } finally {
        await store.close();
      }
    }),
  );

  it(
    "exposes task journal tools only when ctx.taskJournal is supplied and binds caller identity",
    withTempDb(async (dbPath) => {
      const store = await openSqliteTaskJournalStore(dbPath);
      try {
        await store.admitScope({
          runId: "run-4",
          scopeRevision: "scope-1",
          eventId: "e1",
          caller: HOST,
          objectives: [obj("obj-a", ["u-a"])],
        });
        await store.recordAssignment({
          runId: "run-4",
          scopeRevision: "scope-1",
          eventId: "e2",
          caller: HOST,
          assignmentId: "asgn-a",
          objectiveId: "obj-a",
          unitIds: ["u-a"],
          workerId: WORKER_A.id,
          attemptId: "att-1",
          generation: 1,
          expectedEntityRevision: 0,
          status: "active",
        });

        const baseCtx = {} as ToolContext;
        const disabledTools = createToolsForNames(baseCtx, [
          "read_task_journal",
          "open_journal_review",
          "resolve_journal_review",
        ]);
        expect(Object.keys(disabledTools)).toEqual([]);

        const workerCtx = {
          taskJournal: { store, runId: "run-4", caller: WORKER_A },
        } as ToolContext;
        const enabledTools = createToolsForNames(workerCtx, [
          "read_task_journal",
          "open_journal_review",
          "resolve_journal_review",
        ]);
        expect(Object.keys(enabledTools).sort()).toEqual([
          "open_journal_review",
          "read_task_journal",
          "resolve_journal_review",
        ]);

        const toolExecOpts = {
          toolCallId: "tc-1",
          messages: [],
        };
        const openTool = enabledTools.open_journal_review as unknown as {
          execute: (
            input: Record<string, unknown>,
            opts: typeof toolExecOpts,
          ) => Promise<unknown>;
        };
        const opened = (await openTool.execute(
          {
            scopeRevision: "scope-1",
            requestId: "req-tool-1",
            prerequisiteId: "auth",
            accessBoundary: "api",
            affectedObjectiveIds: ["obj-a"],
            decisionOwner: LEAD,
            reason: "blocked on auth",
            question: "Need scoped token",
            neededDecision: "Issue scoped token",
          },
          toolExecOpts,
        )) as { ok: boolean; sequence?: number };
        expect(opened.ok).toBe(true);

        const readTool = enabledTools.read_task_journal as unknown as {
          execute: (
            input: Record<string, unknown>,
            opts: typeof toolExecOpts,
          ) => Promise<unknown>;
        };
        const summary = (await readTool.execute(
          { view: "summary" },
          toolExecOpts,
        )) as {
          available: boolean;
          leadDecisions: Array<{ requestIds: string[] }>;
        };
        expect(summary.available).toBe(true);
        expect(summary.leadDecisions[0]?.requestIds).toEqual(["req-tool-1"]);
      } finally {
        await store.close();
      }
    }),
  );
});
