import { describe, expect, it } from "vitest";
import {
  JOURNAL_SCHEMA_VERSION,
  type JournalEntry,
  JournalEntrySchema,
  reduceTaskJournal,
} from "./index";

const HOST = { kind: "host", id: "host-1" } as const;
const LEAD = { kind: "lead", id: "lead-1" } as const;
const WORKER_7 = { kind: "worker", id: "W7" } as const;
const OPERATOR = { kind: "operator", id: "op-1" } as const;

function base(sequence: number, eventId: string, scopeRevision = "v1") {
  return {
    schemaVersion: JOURNAL_SCHEMA_VERSION,
    runId: "run-42",
    sequence,
    eventId,
    source: HOST,
    scopeRevision,
    timestamp: `2026-12-19T20:00:${String(sequence).padStart(2, "0")}Z`,
  };
}

describe("reduceTaskJournal", () => {
  const admission = {
    ...base(1, "admit"),
    kind: "scope-admitted",
    supersedesRevision: null,
    objectives: [
      {
        objectiveId: "section",
        title: "Check totals",
        acceptanceCriteriaRef: "report",
        requiredUnitIds: ["totals"],
        policyExclusion: null,
        unitExclusions: {},
        legacyInvalid: false,
      },
    ],
  } satisfies JournalEntry;

  it("rejects a history assembled from multiple runs", () => {
    const other = { ...admission, ...base(2, "other"), runId: "other-run" };
    expect(() => reduceTaskJournal([admission, other])).toThrow(/run/i);
  });

  it("does not count a host decision without a receipt as complete", () => {
    const outcome = {
      ...base(2, "result"),
      kind: "outcome-recorded",
      unitId: "totals",
      verdict: "verified",
      settled: true,
      attemptId: null,
      observationId: null,
      blocker: null,
      untestedReason: null,
      evidenceRefs: [],
      legacyInvalid: false,
    } satisfies JournalEntry;
    const missing = reduceTaskJournal([admission, outcome]);
    expect(missing.revisions.v1.summary).toMatchObject({
      complete: 0,
      completeRun: false,
    });
    const unspecified = JournalEntrySchema.parse({
      ...outcome,
      evidenceRefs: [{ kind: "receipt", id: "unspecified" }],
    });
    expect(
      reduceTaskJournal([admission, unspecified]).revisions.v1.summary
        .completeRun,
    ).toBe(false);
    const recorded = reduceTaskJournal([
      admission,
      {
        ...outcome,
        evidenceRefs: [{ kind: "receipt", id: "ok", trusted: true }],
      },
    ]);
    expect(recorded.revisions.v1.summary).toMatchObject({
      complete: 1,
      completeRun: true,
    });
  });

  it("detects a missing first event even when the next row is a duplicate", () => {
    const next = { ...admission, sequence: 2 };
    const history = reduceTaskJournal([next, next]);
    expect(history.sequenceGaps).toEqual([
      { expectedSequence: 1, actualSequence: 2 },
    ]);
    expect(history.lastContiguousSequence).toBe(0);
  });

  it("preserves completed, blocked and unstarted work across replay and restart", () => {
    const entries: JournalEntry[] = [
      {
        ...base(1, "ev-admit"),
        kind: "scope-admitted",
        supersedesRevision: null,
        objectives: [
          {
            objectiveId: "A",
            title: "Verify auth boundary",
            acceptanceCriteriaRef: "criteria:auth",
            requiredUnitIds: ["chk-a"],
            policyExclusion: null,
            unitExclusions: {},
            legacyInvalid: false,
          },
          {
            objectiveId: "B",
            title: "Verify billing export",
            acceptanceCriteriaRef: "criteria:billing",
            requiredUnitIds: ["chk-b"],
            policyExclusion: null,
            unitExclusions: {},
            legacyInvalid: false,
          },
          {
            objectiveId: "C",
            title: "Verify audit log",
            acceptanceCriteriaRef: "criteria:audit",
            requiredUnitIds: ["chk-c"],
            policyExclusion: null,
            unitExclusions: {},
            legacyInvalid: false,
          },
        ],
      },
      {
        ...base(2, "ev-assign-a"),
        kind: "assignment-recorded",
        assignmentId: "asgn-a",
        objectiveId: "A",
        unitIds: ["chk-a"],
        workerId: "W7",
        attemptId: "att-1",
        generation: 1,
        entityRevision: 1,
        status: "active",
        untestedReason: null,
      },
      {
        ...base(3, "ev-assign-b"),
        kind: "assignment-recorded",
        assignmentId: "asgn-b",
        objectiveId: "B",
        unitIds: ["chk-b"],
        workerId: "W7",
        attemptId: "att-2",
        generation: 1,
        entityRevision: 1,
        status: "active",
        untestedReason: null,
      },
      {
        ...base(4, "ev-settle-a"),
        kind: "outcome-recorded",
        unitId: "chk-a",
        objectiveId: "A",
        attemptId: "att-1",
        observationId: "obs-1",
        verdict: "denied",
        settled: true,
        blocker: null,
        untestedReason: null,
        evidenceRefs: [{ id: "E7", kind: "receipt", trusted: true }],
        legacyInvalid: false,
      },
      {
        ...base(5, "ev-block-b"),
        kind: "outcome-recorded",
        unitId: "chk-b",
        objectiveId: "B",
        attemptId: "att-2",
        observationId: "obs-2",
        verdict: "blocked",
        settled: false,
        blocker: "Missing December totals fixture",
        untestedReason: null,
        evidenceRefs: [{ id: "E8", kind: "receipt", trusted: true }],
        legacyInvalid: false,
      },
      {
        ...base(6, "ev-finish-a"),
        kind: "assignment-recorded",
        assignmentId: "asgn-a",
        objectiveId: "A",
        unitIds: ["chk-a"],
        workerId: "W7",
        attemptId: "att-1",
        generation: 1,
        entityRevision: 2,
        status: "finished",
        untestedReason: null,
      },
      {
        ...base(7, "ev-finish-b"),
        kind: "assignment-recorded",
        assignmentId: "asgn-b",
        objectiveId: "B",
        unitIds: ["chk-b"],
        workerId: "W7",
        attemptId: "att-2",
        generation: 1,
        entityRevision: 2,
        status: "finished",
        untestedReason: null,
      },
    ];

    function assertSnapshot(input: JournalEntry[]) {
      const reduced = reduceTaskJournal(input);
      expect(reduced.integrityIssues).toEqual([]);
      expect(reduced.sequenceGaps).toEqual([]);
      const scope = reduced.revisions.v1;
      expect(scope.summary).toMatchObject({
        required: 3,
        complete: 1,
        blocked: 1,
        unstarted: 1,
        excluded: 0,
        needsReview: 0,
        completeRun: false,
      });
      expect(
        scope.objectives.map((o) => [o.objectiveId, o.displayState]),
      ).toEqual([
        ["A", "complete"],
        ["B", "blocked"],
        ["C", "unstarted"],
      ]);
      expect(
        scope.objectives.flatMap((o) =>
          o.units.map((u) => [u.unitId, u.verdict, u.settled]),
        ),
      ).toEqual([
        ["chk-a", "denied", true],
        ["chk-b", "blocked", false],
        ["chk-c", "not-tested", false],
      ]);
    }

    assertSnapshot(entries);
    // Reordered rows
    assertSnapshot([...entries].reverse());
    // Replayed duplicate entries
    assertSnapshot([...entries, entries[3], entries[4]]);
    // Restart via JSON serialization round-trip
    assertSnapshot(JSON.parse(JSON.stringify(entries)) as JournalEntry[]);
  });

  it("documentation review fixture proves domain independence without pentest-specific branches", () => {
    const entries: JournalEntry[] = [
      {
        ...base(1, "doc-admit", "v3"),
        kind: "scope-admitted",
        supersedesRevision: null,
        objectives: [
          {
            objectiveId: "A",
            title: "Review the export headings",
            acceptanceCriteriaRef: "doc-spec:headings",
            requiredUnitIds: ["sec-headings"],
            policyExclusion: null,
            unitExclusions: {},
            legacyInvalid: false,
          },
          {
            objectiveId: "B",
            title: "Review the export totals",
            acceptanceCriteriaRef: "doc-spec:totals",
            requiredUnitIds: ["sec-totals"],
            policyExclusion: null,
            unitExclusions: {},
            legacyInvalid: false,
          },
          {
            objectiveId: "C",
            title: "Review the change log",
            acceptanceCriteriaRef: "doc-spec:changelog",
            requiredUnitIds: ["sec-changelog"],
            policyExclusion: null,
            unitExclusions: {},
            legacyInvalid: false,
          },
        ],
      },
      {
        ...base(2, "doc-settle-headings", "v3"),
        kind: "outcome-recorded",
        unitId: "sec-headings",
        attemptId: "att-1",
        observationId: "obs-headings",
        verdict: "verified",
        settled: true,
        blocker: null,
        untestedReason: null,
        evidenceRefs: [{ id: "E7", kind: "receipt", trusted: true }],
        legacyInvalid: false,
      },
      {
        ...base(3, "doc-block-totals", "v3"),
        kind: "outcome-recorded",
        unitId: "sec-totals",
        attemptId: "att-2",
        observationId: "obs-totals",
        verdict: "blocked",
        settled: false,
        blocker: "The approved fixture is missing the December totals.",
        untestedReason: null,
        evidenceRefs: [{ id: "E8", kind: "receipt", trusted: true }],
        legacyInvalid: false,
      },
      {
        ...base(4, "doc-open-r9", "v3"),
        source: WORKER_7,
        kind: "review-opened",
        requestId: "R9",
        requestRevision: 1,
        affectedObjectiveIds: ["B"],
        affectedUnitIds: ["sec-totals"],
        triggeringEventId: "doc-block-totals",
        prerequisiteId: "fixture:december-totals",
        accessBoundary: "workspace:docs",
        reason: "The approved fixture is missing the December totals.",
        question: "Which approved fixture applies to December totals?",
        neededDecision: "Confirm which approved fixture applies.",
        decisionOwner: LEAD,
        evidenceRefs: [{ id: "E8", kind: "receipt", trusted: true }],
      },
      {
        ...base(5, "doc-answer-r9", "v3"),
        source: LEAD,
        kind: "review-answered",
        requestId: "R9",
        requestRevision: 2,
        reply:
          "Use fixture-2026-12-approved.csv; refer to operator if missing.",
        nextOwner: OPERATOR,
        evidenceRefs: [{ id: "E8", kind: "receipt", trusted: true }],
      },
    ];

    const reduced = reduceTaskJournal(entries);
    const scope = reduced.revisions.v3;
    expect(scope.summary).toMatchObject({
      required: 3,
      complete: 1,
      blocked: 1,
      unstarted: 1,
      pendingDecisions: 1,
      completeRun: false,
    });
    const objB = scope.objectives.find((o) => o.objectiveId === "B");
    expect(objB?.displayState).toBe("blocked");
    expect(objB?.needsDecision).toBe(true);
    expect(objB?.openRequestIds).toEqual(["R9"]);
    // Answering R9 changes decision owner but never completes B
    expect(scope.reviews[0]?.decisionOwner).toEqual(OPERATOR);
    expect(scope.reviews[0]?.replies).toHaveLength(1);
  });
});

describe("reduceTaskJournal — release-check invariants", () => {
  it("keeps conflicting evidence unsettled and marks objective needs-review", () => {
    const reduced = reduceTaskJournal([
      {
        ...base(1, "admit"),
        kind: "scope-admitted",
        supersedesRevision: null,
        objectives: [
          {
            objectiveId: "A",
            title: "Check IDOR",
            acceptanceCriteriaRef: "c:1",
            requiredUnitIds: ["u1"],
            policyExclusion: null,
            unitExclusions: {},
            legacyInvalid: false,
          },
        ],
      },
      {
        ...base(2, "obs-1"),
        kind: "outcome-recorded",
        unitId: "u1",
        attemptId: "att-1",
        observationId: "o1",
        verdict: "denied",
        settled: true,
        blocker: null,
        untestedReason: null,
        evidenceRefs: [{ id: "r1", kind: "receipt", trusted: true }],
        legacyInvalid: false,
      },
      {
        ...base(3, "obs-2"),
        kind: "outcome-recorded",
        unitId: "u1",
        attemptId: "att-2",
        observationId: "o2",
        verdict: "verified",
        settled: true,
        blocker: null,
        untestedReason: null,
        evidenceRefs: [{ id: "r2", kind: "receipt", trusted: true }],
        legacyInvalid: false,
      },
    ]);

    const obj = reduced.revisions.v1.objectives[0];
    expect(obj?.displayState).toBe("needs-review");
    expect(obj?.units[0]?.conflictingEvidence).toBe(true);
    expect(obj?.units[0]?.settled).toBe(false);
    expect(reduced.revisions.v1.summary.completeRun).toBe(false);
  });

  it("never passes an excluded-only scope and keeps exclusions outside required count", () => {
    const reduced = reduceTaskJournal([
      {
        ...base(1, "admit"),
        kind: "scope-admitted",
        supersedesRevision: null,
        objectives: [
          {
            objectiveId: "X",
            title: "Out of policy",
            acceptanceCriteriaRef: "c:x",
            requiredUnitIds: ["ux"],
            policyExclusion: { reason: "Excluded by customer scope" },
            unitExclusions: {},
            legacyInvalid: false,
          },
        ],
      },
    ]);

    expect(reduced.revisions.v1.objectives[0]?.displayState).toBe("excluded");
    expect(reduced.revisions.v1.summary).toMatchObject({
      required: 0,
      excluded: 1,
      completeRun: false,
    });
  });

  it("marks missing identity or empty unit mapping as needs-review", () => {
    const reduced = reduceTaskJournal([
      {
        ...base(1, "admit"),
        kind: "scope-admitted",
        supersedesRevision: null,
        objectives: [
          {
            objectiveId: "",
            title: "Missing ID",
            acceptanceCriteriaRef: "c:1",
            requiredUnitIds: ["u1"],
            policyExclusion: null,
            unitExclusions: {},
            legacyInvalid: false,
          },
          {
            objectiveId: "empty-units",
            title: "Empty mapping",
            acceptanceCriteriaRef: "c:2",
            requiredUnitIds: [],
            policyExclusion: null,
            unitExclusions: {},
            legacyInvalid: false,
          },
        ],
      },
    ]);

    expect(reduced.revisions.v1.objectives[0]?.displayState).toBe(
      "needs-review",
    );
    expect(reduced.revisions.v1.objectives[1]?.displayState).toBe(
      "needs-review",
    );
    expect(reduced.revisions.v1.summary.completeRun).toBe(false);
  });

  it("rejects untrusted references and keeps invalid legacy rows visible in mixed manifests", () => {
    const reduced = reduceTaskJournal([
      {
        ...base(1, "admit"),
        kind: "scope-admitted",
        supersedesRevision: null,
        objectives: [
          {
            objectiveId: "valid",
            title: "Valid objective",
            acceptanceCriteriaRef: "c:v",
            requiredUnitIds: ["u-valid"],
            policyExclusion: null,
            unitExclusions: {},
            legacyInvalid: false,
          },
        ],
      },
      {
        ...base(2, "out-untrusted"),
        kind: "outcome-recorded",
        unitId: "u-valid",
        attemptId: "att-1",
        observationId: "o1",
        verdict: "verified",
        settled: true,
        blocker: null,
        untestedReason: null,
        evidenceRefs: [{ id: "u-ref", kind: "chat-claim", trusted: false }],
        legacyInvalid: false,
      },
      {
        ...base(3, "out-legacy"),
        kind: "outcome-recorded",
        unitId: "legacy-missing-check",
        attemptId: "att-legacy",
        observationId: null,
        verdict: "verified",
        settled: true,
        blocker: null,
        untestedReason: null,
        evidenceRefs: [],
        legacyInvalid: true,
      },
    ]);

    expect(reduced.revisions.v1.objectives[0]?.displayState).toBe(
      "needs-review",
    );
    expect(reduced.revisions.v1.objectives[0]?.units[0]?.settled).toBe(false);
    expect(reduced.revisions.v1.unmatchedLegacyUnits).toHaveLength(1);
    expect(reduced.revisions.v1.unmatchedLegacyUnits[0]?.verdict).toBe(
      "unknown",
    );
    expect(reduced.integrityIssues.map((i) => i.kind)).toEqual([
      "untrusted-evidence",
      "invalid-legacy-record",
    ]);
  });

  it("ignores stale assignment generations, flags conflicting source events and sequence gaps, and preserves prior scope revisions", () => {
    const reduced = reduceTaskJournal([
      {
        ...base(1, "admit-v1", "v1"),
        kind: "scope-admitted",
        supersedesRevision: null,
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
        ],
      },
      {
        ...base(2, "asgn-gen2", "v1"),
        kind: "assignment-recorded",
        assignmentId: "asgn-1",
        objectiveId: "A",
        unitIds: ["u-a"],
        workerId: "W2",
        attemptId: "att-2",
        generation: 2,
        entityRevision: 2,
        status: "active",
        untestedReason: null,
      },
      {
        ...base(3, "asgn-stale", "v1"),
        kind: "assignment-recorded",
        assignmentId: "asgn-1",
        objectiveId: "A",
        unitIds: ["u-a"],
        workerId: "W1",
        attemptId: "att-1",
        generation: 1,
        entityRevision: 1,
        status: "finished",
        untestedReason: null,
      },
      // Conflicting duplicate eventId
      {
        ...base(4, "asgn-gen2", "v1"),
        kind: "assignment-recorded",
        assignmentId: "asgn-1",
        objectiveId: "A",
        unitIds: ["u-a"],
        workerId: "W99",
        attemptId: "att-99",
        generation: 3,
        entityRevision: 3,
        status: "active",
        untestedReason: null,
      },
      // Sequence gap (skips 5) and new scope revision v2
      {
        ...base(6, "admit-v2", "v2"),
        kind: "scope-admitted",
        supersedesRevision: "v1",
        objectives: [
          {
            objectiveId: "A",
            title: "Obj A v2",
            acceptanceCriteriaRef: "c:a:v2",
            requiredUnitIds: ["u-a-v2"],
            policyExclusion: null,
            unitExclusions: {},
            legacyInvalid: false,
          },
        ],
      },
    ]);

    expect(reduced.activeScopeRevision).toBe("v2");
    expect(reduced.revisionOrder).toEqual(["v1", "v2"]);
    expect(reduced.revisions.v1.objectives[0]?.assignments[0]?.workerId).toBe(
      "W2",
    );
    expect(reduced.sequenceGaps).toEqual([
      { expectedSequence: 5, actualSequence: 6 },
    ]);
    expect(reduced.integrityIssues.map((i) => i.kind)).toEqual([
      "stale-generation",
      "conflicting-source-event",
      "sequence-gap",
    ]);
    expect(reduced.revisions.v2.summary.completeRun).toBe(false);
  });

  it("never multiplies denominator across retries and marks finished worker with no decision as needs-review", () => {
    const reduced = reduceTaskJournal([
      {
        ...base(1, "admit"),
        kind: "scope-admitted",
        supersedesRevision: null,
        objectives: [
          {
            objectiveId: "A",
            title: "Single objective",
            acceptanceCriteriaRef: "c:a",
            requiredUnitIds: ["u1"],
            policyExclusion: null,
            unitExclusions: {},
            legacyInvalid: false,
          },
        ],
      },
      {
        ...base(2, "asgn-1"),
        kind: "assignment-recorded",
        assignmentId: "asgn-1",
        objectiveId: "A",
        unitIds: ["u1"],
        workerId: "W1",
        attemptId: "att-1",
        generation: 1,
        entityRevision: 1,
        status: "failed",
        untestedReason: null,
      },
      {
        ...base(3, "asgn-2"),
        kind: "assignment-recorded",
        assignmentId: "asgn-2",
        objectiveId: "A",
        unitIds: ["u1"],
        workerId: "W2",
        attemptId: "att-2",
        generation: 1,
        entityRevision: 1,
        status: "finished",
        untestedReason: null,
      },
    ]);

    expect(reduced.revisions.v1.summary.required).toBe(1);
    expect(reduced.revisions.v1.objectives[0]?.counts.totalUnits).toBe(1);
    expect(reduced.revisions.v1.objectives[0]?.displayState).toBe(
      "needs-review",
    );
  });

  it("keeps withdrawn review closed after replay and rejects stale reply", () => {
    const reduced = reduceTaskJournal([
      {
        ...base(1, "admit"),
        kind: "scope-admitted",
        supersedesRevision: null,
        objectives: [
          {
            objectiveId: "A",
            title: "Obj A",
            acceptanceCriteriaRef: "c:a",
            requiredUnitIds: ["u1"],
            policyExclusion: null,
            unitExclusions: {},
            legacyInvalid: false,
          },
        ],
      },
      {
        ...base(2, "open-r1"),
        source: WORKER_7,
        kind: "review-opened",
        requestId: "R1",
        requestRevision: 1,
        affectedObjectiveIds: ["A"],
        affectedUnitIds: ["u1"],
        triggeringEventId: null,
        prerequisiteId: null,
        accessBoundary: null,
        reason: "Missing fixture",
        question: "Which fixture?",
        neededDecision: "Pick fixture",
        decisionOwner: LEAD,
        evidenceRefs: [],
      },
      {
        ...base(3, "withdraw-r1"),
        kind: "review-closed",
        requestId: "R1",
        requestRevision: 2,
        disposition: "withdrawn",
        reason: "Prerequisite arrived before review",
      },
      {
        ...base(4, "stale-reply-r1"),
        source: LEAD,
        kind: "review-answered",
        requestId: "R1",
        requestRevision: 3,
        reply: "Use fixture B",
        nextOwner: WORKER_7,
        evidenceRefs: [],
      },
    ]);

    const review = reduced.revisions.v1.reviews[0];
    expect(review?.status).toBe("closed");
    expect(review?.disposition).toBe("withdrawn");
    expect(review?.replies).toHaveLength(0);
    expect(reduced.integrityIssues.map((i) => i.kind)).toContain(
      "stale-review-reply",
    );
  });
});
