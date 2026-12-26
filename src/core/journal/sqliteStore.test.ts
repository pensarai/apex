import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { openSqliteTaskJournalStore, type TaskJournalStore } from "./index";

const HOST = { kind: "host", id: "host-1" } as const;
const LEAD = { kind: "lead", id: "lead-1" } as const;
const W1 = { kind: "worker", id: "W1" } as const;
const W2 = { kind: "worker", id: "W2" } as const;
const OPERATOR = { kind: "operator", id: "op-1" } as const;

const tempDirs: string[] = [];
const openStores: TaskJournalStore[] = [];

function tempDbPath() {
  const dir = mkdtempSync(path.join(tmpdir(), "apex-journal-test-"));
  tempDirs.push(dir);
  return path.join(dir, "journal.sqlite");
}

afterEach(async () => {
  for (const store of openStores.splice(0)) {
    await store.close();
  }
  for (const dir of tempDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("openSqliteTaskJournalStore — Slice 2 exit tests", () => {
  it("isolates worker access and review mutations when an objective ID is reused", async () => {
    const store = await openSqliteTaskJournalStore(tempDbPath());
    openStores.push(store);
    const base = { caller: HOST, runId: "revisions", scopeRevision: "v1" };
    const objectives = [
      {
        objectiveId: "A",
        title: "Draft",
        acceptanceCriteriaRef: "criteria",
        requiredUnitIds: ["u"],
        policyExclusion: null,
        unitExclusions: {},
        legacyInvalid: false,
      },
    ];
    const review = {
      ...base,
      eventId: "open",
      requestId: "R",
      affectedObjectiveIds: ["A"],
      reason: "Approval",
      question: "Ready?",
      neededDecision: "Approve",
      decisionOwner: LEAD,
    };
    expect(
      (await store.admitScope({ ...base, eventId: "first", objectives })).ok,
    ).toBe(true);
    expect(
      (
        await store.recordAssignment({
          ...base,
          eventId: "assigned",
          assignmentId: "assignment",
          objectiveId: "A",
          unitIds: ["u"],
          workerId: W1.id,
          attemptId: "first",
          generation: 1,
          expectedEntityRevision: 0,
          status: "active",
        })
      ).ok,
    ).toBe(true);
    expect((await store.openReview({ ...review, caller: W1 })).ok).toBe(true);
    const next = { ...base, scopeRevision: "v2" };
    expect(
      (
        await store.admitScope({
          ...next,
          eventId: "second",
          objectives,
          supersedesRevision: "v1",
        })
      ).ok,
    ).toBe(true);
    const otherReview = {
      ...review,
      ...next,
      eventId: "other",
      requestId: "R2",
    };
    expect
      .soft(
        await store.openReview({
          ...otherReview,
          caller: W1,
          eventId: "denied",
          requestId: "denied",
        }),
      )
      .toMatchObject({ ok: false, code: "unauthorized" });
    expect((await store.openReview(otherReview)).ok).toBe(true);
    expect
      .soft(
        (await store.listEntries(base.runId, W1)).map((entry) => entry.eventId),
      )
      .toEqual(["assigned", "open"]);
    const update = { ...next, requestId: "R", expectedRequestRevision: 1 };
    expect
      .soft(
        await store.answerOrReferReview({
          ...update,
          caller: LEAD,
          eventId: "reply",
          reply: "Approved",
          nextOwner: W1,
        }),
      )
      .toMatchObject({ ok: false, code: "not-found" });
    expect
      .soft(
        await store.closeOrWithdrawReview({
          ...update,
          eventId: "close",
          reason: "Done",
          disposition: "confirmed",
        }),
      )
      .toMatchObject({ ok: false, code: "not-found" });
  });

  it("handles concurrent updates, independent assignments, idempotency, source-event conflict, and withdrawn review replay across restart", async () => {
    const dbPath = tempDbPath();
    const store = await openSqliteTaskJournalStore(dbPath);
    openStores.push(store);

    const admit = await store.admitScope({
      caller: HOST,
      runId: "run-1",
      scopeRevision: "v1",
      eventId: "ev-admit",
      objectives: [
        {
          objectiveId: "A",
          title: "Objective A",
          acceptanceCriteriaRef: "c:a",
          requiredUnitIds: ["u-a"],
          policyExclusion: null,
          unitExclusions: {},
          legacyInvalid: false,
        },
        {
          objectiveId: "B",
          title: "Objective B",
          acceptanceCriteriaRef: "c:b",
          requiredUnitIds: ["u-b"],
          policyExclusion: null,
          unitExclusions: {},
          legacyInvalid: false,
        },
      ],
    });
    expect(admit.ok).toBe(true);

    // Duplicate source event with identical content -> idempotent no-op
    const admitDup = await store.admitScope({
      caller: HOST,
      runId: "run-1",
      scopeRevision: "v1",
      eventId: "ev-admit",
      objectives: [
        {
          objectiveId: "A",
          title: "Objective A",
          acceptanceCriteriaRef: "c:a",
          requiredUnitIds: ["u-a"],
          policyExclusion: null,
          unitExclusions: {},
          legacyInvalid: false,
        },
        {
          objectiveId: "B",
          title: "Objective B",
          acceptanceCriteriaRef: "c:b",
          requiredUnitIds: ["u-b"],
          policyExclusion: null,
          unitExclusions: {},
          legacyInvalid: false,
        },
      ],
    });
    expect(admitDup.ok).toBe(true);
    if (admitDup.ok && admit.ok) {
      expect(admitDup.deduplicated).toBe(true);
      expect(admitDup.sequence).toBe(admit.sequence);
    }

    // Reuse of source eventId with changed content -> conflict
    const admitConflict = await store.admitScope({
      caller: HOST,
      runId: "run-1",
      scopeRevision: "v1",
      eventId: "ev-admit",
      objectives: [],
    });
    expect(admitConflict).toMatchObject({
      ok: false,
      code: "source-event-conflict",
    });

    // Two simultaneous updates to the same assignment -> one winner, one conflict with current owner/revision
    const [race1, race2] = await Promise.all([
      store.recordAssignment({
        caller: HOST,
        runId: "run-1",
        scopeRevision: "v1",
        eventId: "ev-asgn-a-1",
        assignmentId: "asgn-a",
        objectiveId: "A",
        unitIds: ["u-a"],
        workerId: "W1",
        attemptId: "att-1",
        generation: 1,
        expectedEntityRevision: 0,
        status: "active",
      }),
      store.recordAssignment({
        caller: HOST,
        runId: "run-1",
        scopeRevision: "v1",
        eventId: "ev-asgn-a-2",
        assignmentId: "asgn-a",
        objectiveId: "A",
        unitIds: ["u-a"],
        workerId: "W2",
        attemptId: "att-2",
        generation: 1,
        expectedEntityRevision: 0,
        status: "active",
      }),
    ]);
    const winners = [race1, race2].filter((r) => r.ok);
    const losers = [race1, race2].filter((r) => !r.ok);
    expect(winners).toHaveLength(1);
    expect(losers).toHaveLength(1);
    const loser = losers[0];
    expect(loser?.ok).toBe(false);
    if (loser && !loser.ok) {
      expect(loser.code).toBe("revision-conflict");
      expect(loser.currentRevision).toBe(1);
      expect(loser.currentOwner).toEqual({ kind: "worker", id: "W1" });
    }

    // Two different assignments can both advance
    const asgnB = await store.recordAssignment({
      caller: HOST,
      runId: "run-1",
      scopeRevision: "v1",
      eventId: "ev-asgn-b-1",
      assignmentId: "asgn-b",
      objectiveId: "B",
      unitIds: ["u-b"],
      workerId: "W2",
      attemptId: "att-b1",
      generation: 1,
      expectedEntityRevision: 0,
      status: "active",
    });
    expect(asgnB.ok).toBe(true);

    // Assigned worker opens review; lead answers (leaves coverage unchanged); host withdraws
    const opened = await store.openReview({
      caller: W1,
      runId: "run-1",
      scopeRevision: "v1",
      eventId: "ev-rev-open",
      requestId: "R1",
      affectedObjectiveIds: ["A"],
      affectedUnitIds: ["u-a"],
      reason: "Need approved fixture",
      question: "Which fixture applies?",
      neededDecision: "Pick approved fixture",
      decisionOwner: LEAD,
      evidenceRefs: [{ id: "E1", kind: "receipt", trusted: true }],
    });
    expect(opened.ok).toBe(true);

    const answered = await store.answerOrReferReview({
      caller: LEAD,
      runId: "run-1",
      scopeRevision: "v1",
      eventId: "ev-rev-ans",
      requestId: "R1",
      expectedRequestRevision: 1,
      reply: "Referring to operator for fixture confirmation",
      nextOwner: OPERATOR,
    });
    expect(answered.ok).toBe(true);

    // Reply never settles coverage
    const midInspect = await store.inspectRun("run-1", LEAD);
    expect(midInspect.available).toBe(true);
    if (midInspect.available) {
      const objA = midInspect.journal.revisions.v1.objectives.find(
        (o) => o.objectiveId === "A",
      );
      expect(objA?.displayState).toBe("in-progress");
      expect(objA?.counts.settledUnits).toBe(0);
    }

    // Host withdraws R1; stale reply after withdrawal is rejected
    const withdrawn = await store.closeOrWithdrawReview({
      caller: HOST,
      runId: "run-1",
      scopeRevision: "v1",
      eventId: "ev-rev-withdraw",
      requestId: "R1",
      expectedRequestRevision: 2,
      disposition: "withdrawn",
      reason: "Prerequisite satisfied automatically",
    });
    expect(withdrawn.ok).toBe(true);

    const staleReply = await store.answerOrReferReview({
      caller: OPERATOR,
      runId: "run-1",
      scopeRevision: "v1",
      eventId: "ev-rev-stale",
      requestId: "R1",
      expectedRequestRevision: 3,
      reply: "Late answer",
      nextOwner: W1,
    });
    expect(staleReply).toMatchObject({ ok: false, code: "closed" });

    // Close and reopen store from disk to verify persistence and replay
    await store.close();
    const reopened = await openSqliteTaskJournalStore(dbPath);
    openStores.push(reopened);

    const afterRestart = await reopened.inspectRun("run-1", LEAD);
    expect(afterRestart.available).toBe(true);
    if (afterRestart.available) {
      const rev = afterRestart.journal.revisions.v1.reviews[0];
      expect(rev?.status).toBe("closed");
      expect(rev?.disposition).toBe("withdrawn");
      expect(rev?.replies).toHaveLength(1);
    }
  });

  it("enforces caller authority, scoped worker reads, and explicit journal-unavailable state", async () => {
    const dbPath = tempDbPath();
    const store = await openSqliteTaskJournalStore(dbPath);
    openStores.push(store);

    // Existing run without a journal returns explicit journal-unavailable
    const missing = await store.inspectRun("legacy-run-99", LEAD);
    expect(missing).toEqual({
      available: false,
      state: "journal-unavailable",
      runId: "legacy-run-99",
      reason: "No task journal was recorded for this run",
    });

    // Non-host cannot admit scope
    expect(
      await store.admitScope({
        caller: W1,
        runId: "run-2",
        scopeRevision: "v1",
        eventId: "ev-1",
        objectives: [],
      }),
    ).toMatchObject({ ok: false, code: "unauthorized" });

    await store.admitScope({
      caller: HOST,
      runId: "run-2",
      scopeRevision: "v1",
      eventId: "ev-1",
      objectives: [
        {
          objectiveId: "A",
          title: "Obj A",
          acceptanceCriteriaRef: "c:a",
          requiredUnitIds: ["u-a"],
          policyExclusion: null,
          unitExclusions: {},
          legacyInvalid: false,
        },
        {
          objectiveId: "B",
          title: "Obj B",
          acceptanceCriteriaRef: "c:b",
          requiredUnitIds: ["u-b"],
          policyExclusion: null,
          unitExclusions: {},
          legacyInvalid: false,
        },
      ],
    });
    await store.recordAssignment({
      caller: HOST,
      runId: "run-2",
      scopeRevision: "v1",
      eventId: "ev-2",
      assignmentId: "asgn-a",
      objectiveId: "A",
      unitIds: ["u-a"],
      workerId: "W1",
      attemptId: "att-1",
      generation: 1,
      expectedEntityRevision: 0,
      status: "active",
    });

    // Unassigned worker W2 cannot open review on A
    expect(
      await store.openReview({
        caller: W2,
        runId: "run-2",
        scopeRevision: "v1",
        eventId: "ev-3",
        requestId: "R-bad",
        affectedObjectiveIds: ["A"],
        reason: "Unassigned",
        question: "Can I touch A?",
        neededDecision: "No",
        decisionOwner: LEAD,
      }),
    ).toMatchObject({ ok: false, code: "unauthorized" });

    // Worker W1 sees only objective A; lead sees both A and B
    const w1View = await store.inspectRun("run-2", W1);
    const leadView = await store.inspectRun("run-2", LEAD);
    expect(w1View.available).toBe(true);
    expect(leadView.available).toBe(true);
    if (w1View.available && leadView.available) {
      expect(
        w1View.journal.revisions.v1.objectives.map((o) => o.objectiveId),
      ).toEqual(["A"]);
      expect(
        leadView.journal.revisions.v1.objectives.map((o) => o.objectiveId),
      ).toEqual(["A", "B"]);
    }
  });
});
