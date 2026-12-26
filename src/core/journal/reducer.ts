import { isDeepStrictEqual } from "node:util";
import {
  type AdmittedObjective,
  type AssignmentRecordedEntry,
  type EvidenceRef,
  JOURNAL_SCHEMA_VERSION,
  type JournalEntry,
  JournalEntrySchema,
  type JournalIntegrityIssue,
  type JournalVerdict,
  type ObjectiveDisplayState,
  type OutcomeRecordedEntry,
  type ReducedAssignmentState,
  type ReducedObjectiveState,
  type ReducedReviewRequest,
  type ReducedScopeRevision,
  type ReducedScopeSummary,
  type ReducedTaskJournal,
  type ReducedUnitState,
  type ReviewAnsweredEntry,
  type ReviewClosedEntry,
  type ReviewOpenedEntry,
} from "./types";

interface MutableUnit {
  unitId: string;
  excluded: boolean;
  exclusionReason: string | null;
  verdict: JournalVerdict;
  settled: boolean;
  conflictingEvidence: boolean;
  untrustedEvidence: boolean;
  blocker: string | null;
  untestedReasons: string[];
  attemptIds: Set<string>;
  activeAttemptIds: Set<string>;
  finishedAttemptIds: Set<string>;
  observationIds: string[];
  observedVerdicts: Set<JournalVerdict>;
  hasExplicitDecision: boolean;
  evidenceRefs: EvidenceRef[];
  legacyInvalid: boolean;
}

interface MutableScope {
  scopeRevision: string;
  supersedesRevision: string | null;
  admittedSequence: number;
  objectives: AdmittedObjective[];
  units: Map<string, MutableUnit>;
  unmatchedLegacyUnits: Map<string, MutableUnit>;
  assignments: Map<string, ReducedAssignmentState>;
  reviews: Map<string, ReducedReviewRequest>;
}

function createMutableUnit(
  unitId: string,
  exclusionReason: string | null,
  legacyInvalid = false,
): MutableUnit {
  const excluded = exclusionReason !== null;
  return {
    unitId,
    excluded,
    exclusionReason,
    verdict: legacyInvalid ? "unknown" : excluded ? "excluded" : "not-tested",
    settled: excluded && !legacyInvalid,
    conflictingEvidence: false,
    untrustedEvidence: false,
    blocker: null,
    untestedReasons: [],
    attemptIds: new Set(),
    activeAttemptIds: new Set(),
    finishedAttemptIds: new Set(),
    observationIds: [],
    observedVerdicts: new Set(),
    hasExplicitDecision: excluded,
    evidenceRefs: [],
    legacyInvalid,
  };
}

function finalizeUnit(unit: MutableUnit): ReducedUnitState {
  const attempted = unit.attemptIds.size > 0;
  const activeAttempt = unit.activeAttemptIds.size > 0;
  const endedWithoutDecision =
    !unit.excluded &&
    !unit.settled &&
    !activeAttempt &&
    unit.finishedAttemptIds.size > 0 &&
    !unit.hasExplicitDecision &&
    unit.untestedReasons.length === 0 &&
    unit.blocker === null;

  return {
    unitId: unit.unitId,
    excluded: unit.excluded,
    exclusionReason: unit.exclusionReason,
    verdict: unit.verdict,
    settled: unit.settled,
    conflictingEvidence: unit.conflictingEvidence,
    untrustedEvidence: unit.untrustedEvidence,
    blocker: unit.blocker,
    untestedReasons: [...unit.untestedReasons],
    attempted,
    activeAttempt,
    endedWithoutDecision,
    attemptIds: [...unit.attemptIds],
    observationIds: [...unit.observationIds],
    evidenceRefs: [...unit.evidenceRefs],
    legacyInvalid: unit.legacyInvalid,
  };
}

function pushUnique(list: string[], value: string | null | undefined) {
  if (value && !list.includes(value)) list.push(value);
}

function dedupeEvidenceRefs(
  existing: EvidenceRef[],
  incoming: readonly EvidenceRef[],
) {
  const seen = new Set(existing.map((ref) => `${ref.kind}:${ref.id}`));
  for (const ref of incoming) {
    const key = `${ref.kind}:${ref.id}`;
    if (!seen.has(key)) {
      seen.add(key);
      existing.push(ref);
    }
  }
}

function applyAssignment(
  scope: MutableScope,
  entry: AssignmentRecordedEntry,
  issues: JournalIntegrityIssue[],
) {
  const existing = scope.assignments.get(entry.assignmentId);
  if (existing && entry.generation < existing.generation) {
    issues.push({
      kind: "stale-generation",
      sequence: entry.sequence,
      eventId: entry.eventId,
      message: `Assignment ${entry.assignmentId} rejected stale generation ${entry.generation} (current ${existing.generation})`,
    });
    return;
  }

  const {
    schemaVersion,
    runId,
    sequence,
    eventId,
    source,
    scopeRevision,
    timestamp,
    kind,
    ...assignment
  } = entry;
  scope.assignments.set(entry.assignmentId, assignment);

  for (const unitId of entry.unitIds) {
    const unit = scope.units.get(unitId);
    if (!unit) continue;
    if (entry.status !== "assigned" && entry.status !== "superseded") {
      unit.attemptIds.add(entry.attemptId);
    }
    if (entry.status === "active") {
      unit.activeAttemptIds.add(entry.attemptId);
      unit.finishedAttemptIds.delete(entry.attemptId);
    } else if (entry.status === "finished" || entry.status === "failed") {
      unit.activeAttemptIds.delete(entry.attemptId);
      unit.finishedAttemptIds.add(entry.attemptId);
      if (entry.untestedReason) {
        pushUnique(unit.untestedReasons, entry.untestedReason);
      }
    } else if (entry.status === "superseded") {
      unit.activeAttemptIds.delete(entry.attemptId);
    }
  }
}

function applyOutcome(
  scope: MutableScope,
  entry: OutcomeRecordedEntry,
  issues: JournalIntegrityIssue[],
) {
  const unitId = entry.unitId.trim();
  const admittedUnit = unitId ? scope.units.get(unitId) : undefined;

  if (!admittedUnit || entry.legacyInvalid) {
    const key = unitId || `legacy:${entry.eventId}`;
    let legacy = scope.unmatchedLegacyUnits.get(key);
    if (!legacy) {
      legacy = createMutableUnit(key, null, true);
      scope.unmatchedLegacyUnits.set(key, legacy);
    }
    legacy.verdict = "unknown";
    legacy.settled = false;
    legacy.legacyInvalid = true;
    if (entry.attemptId) legacy.attemptIds.add(entry.attemptId);
    if (entry.observationId)
      pushUnique(legacy.observationIds, entry.observationId);
    dedupeEvidenceRefs(legacy.evidenceRefs, entry.evidenceRefs);
    issues.push({
      kind: "invalid-legacy-record",
      sequence: entry.sequence,
      eventId: entry.eventId,
      message: `Outcome references invalid or unadmitted unit "${entry.unitId}"`,
    });
    return;
  }

  if (entry.attemptId) admittedUnit.attemptIds.add(entry.attemptId);
  if (entry.observationId) {
    pushUnique(admittedUnit.observationIds, entry.observationId);
  }
  dedupeEvidenceRefs(admittedUnit.evidenceRefs, entry.evidenceRefs);

  pushUnique(admittedUnit.untestedReasons, entry.untestedReason);
  if (admittedUnit.excluded) return;

  const decision = entry.verdict === "verified" || entry.verdict === "denied";
  if (decision) admittedUnit.observedVerdicts.add(entry.verdict);
  const missingReceipt =
    decision && entry.settled && entry.evidenceRefs.length === 0;
  if (missingReceipt || entry.evidenceRefs.some((ref) => !ref.trusted)) {
    admittedUnit.untrustedEvidence = true;
    issues.push({
      kind: "untrusted-evidence",
      sequence: entry.sequence,
      eventId: entry.eventId,
      message: `Outcome for unit "${unitId}" has missing or untrusted evidence`,
    });
  }
  admittedUnit.verdict = entry.verdict;
  admittedUnit.conflictingEvidence = admittedUnit.observedVerdicts.size > 1;
  admittedUnit.blocker =
    entry.verdict === "blocked"
      ? (entry.blocker ?? "Blocked")
      : entry.verdict === "unresolved"
        ? entry.blocker
        : null;
  admittedUnit.hasExplicitDecision = decision || entry.verdict === "blocked";
  admittedUnit.settled =
    decision &&
    entry.settled &&
    !admittedUnit.conflictingEvidence &&
    !admittedUnit.untrustedEvidence;
}

function applyReviewOpened(scope: MutableScope, entry: ReviewOpenedEntry) {
  const existing = scope.reviews.get(entry.requestId);
  if (existing) return;
  scope.reviews.set(entry.requestId, {
    requestId: entry.requestId,
    scopeRevision: entry.scopeRevision,
    requestRevision: entry.requestRevision,
    status: "open",
    disposition: null,
    closeReason: null,
    affectedObjectiveIds: [...entry.affectedObjectiveIds],
    affectedUnitIds: [...entry.affectedUnitIds],
    triggeringEventId: entry.triggeringEventId,
    prerequisiteId: entry.prerequisiteId,
    accessBoundary: entry.accessBoundary,
    reason: entry.reason,
    question: entry.question,
    neededDecision: entry.neededDecision,
    openedBy: entry.source,
    decisionOwner: entry.decisionOwner,
    evidenceRefs: [...entry.evidenceRefs],
    replies: [],
    openedAt: entry.timestamp,
    openedSequence: entry.sequence,
    updatedSequence: entry.sequence,
  });
}

function applyReviewAnswered(
  scope: MutableScope,
  entry: ReviewAnsweredEntry,
  issues: JournalIntegrityIssue[],
) {
  const review = scope.reviews.get(entry.requestId);
  if (!review) return;
  if (review.status === "closed") {
    issues.push({
      kind: "stale-review-reply",
      sequence: entry.sequence,
      eventId: entry.eventId,
      message: `Rejected reply to closed review request ${entry.requestId}`,
    });
    return;
  }
  review.requestRevision = entry.requestRevision;
  review.decisionOwner = entry.nextOwner;
  review.updatedSequence = entry.sequence;
  review.replies.push({
    sequence: entry.sequence,
    eventId: entry.eventId,
    requestRevision: entry.requestRevision,
    author: entry.source,
    reply: entry.reply,
    nextOwner: entry.nextOwner,
    evidenceRefs: [...entry.evidenceRefs],
    timestamp: entry.timestamp,
  });
}

function applyReviewClosed(scope: MutableScope, entry: ReviewClosedEntry) {
  const review = scope.reviews.get(entry.requestId);
  if (!review) return;
  review.status = "closed";
  review.disposition = entry.disposition;
  review.closeReason = entry.reason;
  review.requestRevision = entry.requestRevision;
  review.updatedSequence = entry.sequence;
}

function deriveObjectiveState(
  objective: AdmittedObjective,
  units: ReducedUnitState[],
  assignments: ReducedAssignmentState[],
  openRequestIds: string[],
): ReducedObjectiveState {
  const needsReviewReasons: string[] = [];
  const untestedReasons: string[] = [];

  if (objective.legacyInvalid) {
    needsReviewReasons.push("invalid-legacy-objective");
  }
  if (objective.objectiveId.trim().length === 0) {
    needsReviewReasons.push("missing-objective-id");
  }

  const allExcluded =
    objective.policyExclusion !== null ||
    (units.length > 0 && units.every((unit) => unit.excluded));

  if (!allExcluded && objective.requiredUnitIds.length === 0) {
    needsReviewReasons.push("empty-unit-mapping");
  }

  for (const unit of units) {
    if (unit.legacyInvalid) {
      pushUnique(needsReviewReasons, `unit:${unit.unitId}:legacy-invalid`);
    }
    if (unit.conflictingEvidence) {
      pushUnique(
        needsReviewReasons,
        `unit:${unit.unitId}:conflicting-evidence`,
      );
    }
    if (unit.untrustedEvidence) {
      pushUnique(needsReviewReasons, `unit:${unit.unitId}:untrusted-evidence`);
    }
    if (unit.verdict === "unknown") {
      pushUnique(needsReviewReasons, `unit:${unit.unitId}:unknown-outcome`);
    }
    if (unit.endedWithoutDecision) {
      pushUnique(
        needsReviewReasons,
        `unit:${unit.unitId}:ended-without-decision`,
      );
    }
    for (const reason of unit.untestedReasons) {
      pushUnique(untestedReasons, reason);
    }
  }

  for (const assignment of assignments) {
    if (assignment.untestedReason) {
      pushUnique(untestedReasons, assignment.untestedReason);
    }
  }

  const inScopeUnits = units.filter((unit) => !unit.excluded);
  const settledUnits = inScopeUnits.filter((unit) => unit.settled);
  const blockedUnits = inScopeUnits.filter(
    (unit) => !unit.settled && unit.blocker !== null,
  );
  const excludedUnits = units.filter((unit) => unit.excluded);
  const openUnits = inScopeUnits.filter((unit) => !unit.settled);
  const needsReviewUnits = inScopeUnits.filter(
    (unit) =>
      unit.legacyInvalid ||
      unit.conflictingEvidence ||
      unit.untrustedEvidence ||
      unit.verdict === "unknown" ||
      unit.endedWithoutDecision,
  );

  const anyActive =
    inScopeUnits.some((unit) => unit.activeAttempt) ||
    assignments.some((assignment) => assignment.status === "active");
  const anyStarted =
    inScopeUnits.some((unit) => unit.attempted) ||
    assignments.some(
      (assignment) =>
        assignment.status === "active" ||
        assignment.status === "finished" ||
        assignment.status === "failed",
    );

  let displayState: ObjectiveDisplayState;
  if (needsReviewReasons.length > 0) {
    displayState = "needs-review";
  } else if (allExcluded) {
    displayState = "excluded";
  } else if (
    inScopeUnits.length > 0 &&
    settledUnits.length === inScopeUnits.length
  ) {
    displayState = "complete";
  } else if (blockedUnits.length > 0) {
    displayState = "blocked";
  } else if (anyActive && openUnits.length > 0) {
    displayState = "in-progress";
  } else if (anyStarted && openUnits.length > 0) {
    displayState = "incomplete";
  } else {
    displayState = "unstarted";
  }

  const exclusionReason =
    objective.policyExclusion?.reason ??
    (allExcluded
      ? (excludedUnits.find((unit) => unit.exclusionReason !== null)
          ?.exclusionReason ?? "Excluded by policy")
      : null);

  return {
    objectiveId: objective.objectiveId,
    title: objective.title,
    acceptanceCriteriaRef: objective.acceptanceCriteriaRef,
    displayState,
    needsDecision: openRequestIds.length > 0,
    openRequestIds,
    exclusionReason,
    needsReviewReasons,
    untestedReasons,
    counts: {
      totalUnits: units.length,
      inScopeUnits: inScopeUnits.length,
      settledUnits: settledUnits.length,
      blockedUnits: blockedUnits.length,
      excludedUnits: excludedUnits.length,
      openUnits: openUnits.length,
      needsReviewUnits: needsReviewUnits.length,
    },
    units,
    assignments,
    legacyInvalid: objective.legacyInvalid,
  };
}

function summarizeScope(
  objectives: ReducedObjectiveState[],
  reviews: ReducedReviewRequest[],
  unmatchedLegacyUnits: ReducedUnitState[],
  integrityIssues: JournalIntegrityIssue[],
  sequenceGaps: Array<{ expectedSequence: number; actualSequence: number }>,
): ReducedScopeSummary {
  const counts: Record<ObjectiveDisplayState, number> = {
    complete: 0,
    blocked: 0,
    "in-progress": 0,
    incomplete: 0,
    unstarted: 0,
    "needs-review": 0,
    excluded: 0,
  };
  for (const objective of objectives) counts[objective.displayState]++;
  const required = objectives.length - counts.excluded;
  return {
    required,
    complete: counts.complete,
    blocked: counts.blocked,
    inProgress: counts["in-progress"],
    incomplete: counts.incomplete,
    unstarted: counts.unstarted,
    needsReview: counts["needs-review"],
    excluded: counts.excluded,
    pendingDecisions: reviews.filter((review) => review.status === "open")
      .length,
    completeRun:
      required > 0 &&
      counts.complete === required &&
      unmatchedLegacyUnits.length === 0 &&
      integrityIssues.length === 0 &&
      sequenceGaps.length === 0,
  };
}

export function reduceTaskJournal(
  entries: readonly JournalEntry[],
  options?: { activeScopeRevision?: string },
): ReducedTaskJournal {
  const parsed = entries.map((entry) => JournalEntrySchema.parse(entry));
  const sorted = parsed.sort((a, b) => a.sequence - b.sequence);

  const integrityIssues: JournalIntegrityIssue[] = [];
  const sequenceGaps: Array<{
    expectedSequence: number;
    actualSequence: number;
  }> = [];
  const seenEvents = new Map<string, Omit<JournalEntry, "sequence">>();
  const scopes = new Map<string, MutableScope>();
  const revisionOrder: string[] = [];

  const runId = sorted[0]?.runId ?? null;
  let headSequence = 0;
  let lastContiguousSequence = 0;

  for (const entry of sorted) {
    if (entry.runId !== runId)
      throw new Error("A task journal must belong to one run");
    const { sequence, ...payload } = entry;
    if (sequence > headSequence + 1) {
      sequenceGaps.push({
        expectedSequence: headSequence + 1,
        actualSequence: sequence,
      });
      integrityIssues.push({
        kind: "sequence-gap",
        sequence,
        eventId: entry.eventId,
        message: `Gap in journal sequence between ${headSequence} and ${sequence}`,
      });
    }
    headSequence = sequence;
    if (sequenceGaps.length === 0) lastContiguousSequence = sequence;
    const prior = seenEvents.get(entry.eventId);
    if (prior) {
      if (!isDeepStrictEqual(prior, payload)) {
        integrityIssues.push({
          kind: "conflicting-source-event",
          sequence,
          eventId: entry.eventId,
          message: `Duplicate source event ${entry.eventId} has conflicting content`,
        });
      }
      continue;
    }
    seenEvents.set(entry.eventId, payload);

    if (entry.kind === "scope-admitted") {
      if (!scopes.has(entry.scopeRevision)) {
        const units = new Map<string, MutableUnit>();
        for (const obj of entry.objectives) {
          for (const unitId of obj.requiredUnitIds) {
            if (!units.has(unitId)) {
              const exclusionReason =
                obj.policyExclusion?.reason ??
                obj.unitExclusions[unitId] ??
                null;
              units.set(
                unitId,
                createMutableUnit(unitId, exclusionReason, obj.legacyInvalid),
              );
            }
          }
        }
        scopes.set(entry.scopeRevision, {
          scopeRevision: entry.scopeRevision,
          supersedesRevision: entry.supersedesRevision,
          admittedSequence: entry.sequence,
          objectives: entry.objectives,
          units,
          unmatchedLegacyUnits: new Map(),
          assignments: new Map(),
          reviews: new Map(),
        });
        revisionOrder.push(entry.scopeRevision);
      }
      continue;
    }

    const scope = scopes.get(entry.scopeRevision);
    if (!scope) {
      integrityIssues.push({
        kind: "unadmitted-scope",
        sequence: entry.sequence,
        eventId: entry.eventId,
        message: `Entry references unadmitted scope revision "${entry.scopeRevision}"`,
      });
      continue;
    }

    switch (entry.kind) {
      case "assignment-recorded":
        applyAssignment(scope, entry, integrityIssues);
        break;
      case "outcome-recorded":
        applyOutcome(scope, entry, integrityIssues);
        break;
      case "review-opened":
        applyReviewOpened(scope, entry);
        break;
      case "review-answered":
        applyReviewAnswered(scope, entry, integrityIssues);
        break;
      case "review-closed":
        applyReviewClosed(scope, entry);
        break;
    }
  }

  const revisions: Record<string, ReducedScopeRevision> = {};
  for (const revision of revisionOrder) {
    const scope = scopes.get(revision);
    if (!scope) continue;
    const reviews = [...scope.reviews.values()];
    const assignments = [...scope.assignments.values()];
    const finalizedUnits = new Map<string, ReducedUnitState>();
    for (const [unitId, unit] of scope.units) {
      finalizedUnits.set(unitId, finalizeUnit(unit));
    }

    const objectives = scope.objectives.map((obj) => {
      const objUnits = obj.requiredUnitIds
        .map((unitId) => finalizedUnits.get(unitId))
        .filter((unit): unit is ReducedUnitState => unit !== undefined);
      const objAssignments = assignments.filter(
        (assignment) => assignment.objectiveId === obj.objectiveId,
      );
      const openRequestIds = reviews
        .filter(
          (review) =>
            review.status === "open" &&
            review.affectedObjectiveIds.includes(obj.objectiveId),
        )
        .map((review) => review.requestId);
      return deriveObjectiveState(
        obj,
        objUnits,
        objAssignments,
        openRequestIds,
      );
    });

    const unmatchedLegacyUnits = [...scope.unmatchedLegacyUnits.values()].map(
      finalizeUnit,
    );
    const summary = summarizeScope(
      objectives,
      reviews,
      unmatchedLegacyUnits,
      integrityIssues,
      sequenceGaps,
    );

    revisions[revision] = {
      scopeRevision: scope.scopeRevision,
      supersedesRevision: scope.supersedesRevision,
      admittedSequence: scope.admittedSequence,
      objectives,
      unmatchedLegacyUnits,
      reviews,
      summary,
    };
  }

  const activeScopeRevision =
    options?.activeScopeRevision ??
    (revisionOrder.length > 0
      ? (revisionOrder[revisionOrder.length - 1] ?? null)
      : null);

  return {
    schemaVersion: JOURNAL_SCHEMA_VERSION,
    runId,
    headSequence,
    lastContiguousSequence,
    activeScopeRevision,
    revisions,
    revisionOrder,
    integrityIssues,
    sequenceGaps,
  };
}
