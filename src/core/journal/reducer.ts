import {
  type AdmittedObjective,
  type AssignmentRecordedEntry,
  type EvidenceRef,
  type ExternalUnitCoverage,
  JOURNAL_SCHEMA_VERSION,
  type JournalCoverageDiff,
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

const SETTLED_DECISION_VERDICTS = new Set<JournalVerdict>([
  "verified",
  "denied",
  "excluded",
]);

function canonicalPayload(entry: JournalEntry): string {
  const { sequence: _sequence, ...rest } = entry;
  return JSON.stringify(sortKeys(rest));
}

function sortKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      out[key] = sortKeys((value as Record<string, unknown>)[key]);
    }
    return out;
  }
  return value;
}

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
  hasExplicitUntestedReason: boolean;
  evidenceRefs: EvidenceRef[];
  legacyInvalid: boolean;
}

interface MutableScope {
  scopeRevision: string;
  supersedesRevision: string | null;
  admittedSequence: number;
  objectives: AdmittedObjective[];
  objectiveIds: Set<string>;
  unitToObjectiveIds: Map<string, Set<string>>;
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
    hasExplicitUntestedReason: false,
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
    !unit.hasExplicitUntestedReason &&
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

  const next: ReducedAssignmentState = {
    assignmentId: entry.assignmentId,
    objectiveId: entry.objectiveId,
    unitIds: [...entry.unitIds],
    workerId: entry.workerId,
    ...(entry.workerSessionId
      ? { workerSessionId: entry.workerSessionId }
      : {}),
    attemptId: entry.attemptId,
    generation: entry.generation,
    entityRevision: entry.entityRevision,
    status: entry.status,
    untestedReason: entry.untestedReason,
  };
  scope.assignments.set(entry.assignmentId, next);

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
        unit.hasExplicitUntestedReason = true;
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

  const hasUntrusted = entry.evidenceRefs.some((ref) => !ref.trusted);
  if (hasUntrusted) {
    admittedUnit.untrustedEvidence = true;
    admittedUnit.settled = false;
    issues.push({
      kind: "untrusted-evidence",
      sequence: entry.sequence,
      eventId: entry.eventId,
      message: `Outcome for unit "${unitId}" includes untrusted evidence reference`,
    });
  }

  if (entry.untestedReason) {
    pushUnique(admittedUnit.untestedReasons, entry.untestedReason);
    admittedUnit.hasExplicitUntestedReason = true;
  }

  if (admittedUnit.excluded) {
    return;
  }

  if (entry.verdict === "verified" || entry.verdict === "denied") {
    admittedUnit.observedVerdicts.add(entry.verdict);
  }

  const hasConflict =
    admittedUnit.observedVerdicts.has("verified") &&
    admittedUnit.observedVerdicts.has("denied");

  if (hasConflict) {
    admittedUnit.conflictingEvidence = true;
    admittedUnit.settled = false;
    admittedUnit.verdict = entry.verdict;
    return;
  }

  admittedUnit.verdict = entry.verdict;

  if (entry.verdict === "blocked") {
    admittedUnit.blocker = entry.blocker ?? "Blocked";
    admittedUnit.settled = false;
    admittedUnit.hasExplicitDecision = true;
    return;
  }

  if (entry.verdict === "unknown") {
    admittedUnit.settled = false;
    return;
  }

  if (entry.verdict === "unresolved") {
    admittedUnit.settled = false;
    admittedUnit.blocker = entry.blocker;
    return;
  }

  if (entry.verdict === "not-tested") {
    admittedUnit.settled = false;
    return;
  }

  if (SETTLED_DECISION_VERDICTS.has(entry.verdict)) {
    admittedUnit.blocker = null;
    admittedUnit.hasExplicitDecision = true;
    admittedUnit.settled =
      entry.settled &&
      !admittedUnit.conflictingEvidence &&
      !admittedUnit.untrustedEvidence;
  }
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
  let required = 0;
  let complete = 0;
  let blocked = 0;
  let inProgress = 0;
  let incomplete = 0;
  let unstarted = 0;
  let needsReview = 0;
  let excluded = 0;

  for (const obj of objectives) {
    if (obj.displayState === "excluded") {
      excluded += 1;
      continue;
    }
    required += 1;
    switch (obj.displayState) {
      case "complete":
        complete += 1;
        break;
      case "blocked":
        blocked += 1;
        break;
      case "in-progress":
        inProgress += 1;
        break;
      case "incomplete":
        incomplete += 1;
        break;
      case "unstarted":
        unstarted += 1;
        break;
      case "needs-review":
        needsReview += 1;
        break;
    }
  }

  const pendingDecisions = reviews.filter((r) => r.status === "open").length;
  const completeRun =
    required > 0 &&
    complete === required &&
    needsReview === 0 &&
    unmatchedLegacyUnits.length === 0 &&
    integrityIssues.length === 0 &&
    sequenceGaps.length === 0;

  return {
    required,
    complete,
    blocked,
    inProgress,
    incomplete,
    unstarted,
    needsReview,
    excluded,
    pendingDecisions,
    completeRun,
  };
}

export function reduceTaskJournal(
  entries: readonly JournalEntry[],
  options?: { activeScopeRevision?: string },
): ReducedTaskJournal {
  const parsed = entries.map((entry) => JournalEntrySchema.parse(entry));
  const sorted = [...parsed].sort((a, b) => a.sequence - b.sequence);

  const integrityIssues: JournalIntegrityIssue[] = [];
  const sequenceGaps: Array<{
    expectedSequence: number;
    actualSequence: number;
  }> = [];
  const seenEvents = new Map<string, string>();
  const scopes = new Map<string, MutableScope>();
  const revisionOrder: string[] = [];

  let runId: string | null = null;
  let headSequence = 0;
  let lastContiguousSequence = 0;
  let seenSequence = false;

  for (const entry of sorted) {
    if (runId === null) runId = entry.runId;

    const digest = canonicalPayload(entry);
    const prior = seenEvents.get(entry.eventId);
    if (prior !== undefined) {
      if (prior !== digest) {
        integrityIssues.push({
          kind: "conflicting-source-event",
          sequence: entry.sequence,
          eventId: entry.eventId,
          message: `Duplicate source event ${entry.eventId} has conflicting content`,
        });
      }
      if (entry.sequence > headSequence) headSequence = entry.sequence;
      continue;
    }
    seenEvents.set(entry.eventId, digest);

    if (!seenSequence) {
      seenSequence = true;
      if (entry.sequence > 1) {
        sequenceGaps.push({
          expectedSequence: 1,
          actualSequence: entry.sequence,
        });
        integrityIssues.push({
          kind: "sequence-gap",
          sequence: entry.sequence,
          eventId: entry.eventId,
          message: `Missing journal entries before sequence ${entry.sequence}`,
        });
      } else {
        lastContiguousSequence = 1;
      }
    } else if (entry.sequence > headSequence + 1) {
      sequenceGaps.push({
        expectedSequence: headSequence + 1,
        actualSequence: entry.sequence,
      });
      integrityIssues.push({
        kind: "sequence-gap",
        sequence: entry.sequence,
        eventId: entry.eventId,
        message: `Gap in journal sequence between ${headSequence} and ${entry.sequence}`,
      });
    } else if (
      sequenceGaps.length === 0 &&
      entry.sequence === lastContiguousSequence + 1
    ) {
      lastContiguousSequence = entry.sequence;
    }

    if (entry.sequence > headSequence) headSequence = entry.sequence;

    if (entry.kind === "scope-admitted") {
      if (!scopes.has(entry.scopeRevision)) {
        const objectiveIds = new Set<string>();
        const unitToObjectiveIds = new Map<string, Set<string>>();
        const units = new Map<string, MutableUnit>();
        for (const obj of entry.objectives) {
          objectiveIds.add(obj.objectiveId);
          for (const unitId of obj.requiredUnitIds) {
            let owners = unitToObjectiveIds.get(unitId);
            if (!owners) {
              owners = new Set();
              unitToObjectiveIds.set(unitId, owners);
            }
            owners.add(obj.objectiveId);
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
          objectives: entry.objectives.map((obj) => ({
            ...obj,
            requiredUnitIds: [...obj.requiredUnitIds],
            unitExclusions: { ...obj.unitExclusions },
          })),
          objectiveIds,
          unitToObjectiveIds,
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

export function compareJournalWithCoverage(
  reduced: ReducedTaskJournal,
  scopeRevision: string,
  externalUnits: readonly ExternalUnitCoverage[],
): JournalCoverageDiff {
  const scope = reduced.revisions[scopeRevision];
  const differences: string[] = [];

  if (!scope) {
    differences.push(`Scope revision "${scopeRevision}" not found in journal`);
    return {
      scopeRevision,
      sequence: reduced.headSequence,
      matches: false,
      differences,
    };
  }

  const journalByUnit = new Map<string, ReducedUnitState>();
  for (const objective of scope.objectives) {
    for (const unit of objective.units) {
      journalByUnit.set(unit.unitId, unit);
    }
  }

  const externalByUnit = new Map<string, ExternalUnitCoverage>();
  for (const ext of externalUnits) {
    externalByUnit.set(ext.unitId, ext);
  }

  for (const [unitId, journalUnit] of journalByUnit) {
    const ext = externalByUnit.get(unitId);
    if (!ext) {
      differences.push(
        `Unit "${unitId}" present in journal but missing externally`,
      );
      continue;
    }
    if (journalUnit.verdict !== ext.verdict) {
      differences.push(
        `Unit "${unitId}" verdict mismatch: journal=${journalUnit.verdict} external=${ext.verdict}`,
      );
    }
    if (journalUnit.settled !== ext.settled) {
      differences.push(
        `Unit "${unitId}" settled mismatch: journal=${journalUnit.settled} external=${ext.settled}`,
      );
    }
    if (ext.excluded !== undefined && journalUnit.excluded !== ext.excluded) {
      differences.push(
        `Unit "${unitId}" excluded mismatch: journal=${journalUnit.excluded} external=${ext.excluded}`,
      );
    }
    if (
      ext.blocker !== undefined &&
      (journalUnit.blocker ?? null) !== (ext.blocker ?? null)
    ) {
      differences.push(
        `Unit "${unitId}" blocker mismatch: journal=${journalUnit.blocker} external=${ext.blocker}`,
      );
    }
  }

  for (const unitId of externalByUnit.keys()) {
    if (!journalByUnit.has(unitId)) {
      differences.push(
        `Unit "${unitId}" present externally but missing in journal`,
      );
    }
  }

  return {
    scopeRevision,
    sequence: reduced.headSequence,
    matches: differences.length === 0,
    differences,
  };
}
