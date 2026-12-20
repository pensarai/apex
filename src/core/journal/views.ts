import type {
  JournalParticipant,
  ObjectiveDisplayState,
  ReducedObjectiveState,
  ReducedReviewRequest,
  ReducedScopeSummary,
  ReducedTaskJournal,
} from "./types";

export interface DecisionQueueItem {
  groupKey: string;
  prerequisiteId: string | null;
  accessBoundary: string | null;
  scopeRevision: string;
  decisionOwner: JournalParticipant;
  requestIds: string[];
  affectedObjectiveIds: string[];
  affectedRequiredCount: number;
  oldestOpenedSequence: number;
  requests: ReducedReviewRequest[];
}

export interface ObjectiveSummaryRow {
  objectiveId: string;
  title: string;
  displayState: ObjectiveDisplayState;
  needsDecision: boolean;
  openRequestIds: string[];
  settledUnits: number;
  inScopeUnits: number;
  blockedUnits: number;
  excludedUnits: number;
}

export interface JournalSummaryView {
  available: true;
  runId: string;
  scopeRevision: string;
  sequence: number;
  summary: ReducedScopeSummary;
  leadDecisions: DecisionQueueItem[];
  operatorDecisions: DecisionQueueItem[];
  otherDecisions: DecisionQueueItem[];
  objectives: ObjectiveSummaryRow[];
}

export interface JournalObjectiveDetailView {
  available: true;
  found: boolean;
  runId: string;
  scopeRevision: string;
  sequence: number;
  objective: ReducedObjectiveState | null;
  reviews: ReducedReviewRequest[];
}

export interface JournalPendingNotice {
  runId: string;
  recipient: JournalParticipant;
  pending: boolean;
  latestSequence: number;
  acknowledgedSequence: number;
  actionableRequests: ReducedReviewRequest[];
}

export interface JournalCloseoutCheck {
  runId: string;
  reviewedSequence: number;
  headSequence: number;
  accepted: boolean;
  reason: "up-to-date" | "stale-sequence" | "journal-unavailable";
  missedSequences: number;
  completeRun: boolean;
  pendingDecisions: number;
}

function buildDecisionGroups(
  openReviews: readonly ReducedReviewRequest[],
  requiredObjectiveIds: ReadonlySet<string>,
): DecisionQueueItem[] {
  const groups = new Map<string, ReducedReviewRequest[]>();

  for (const review of openReviews) {
    const key = review.prerequisiteId
      ? [
          review.prerequisiteId,
          `${review.decisionOwner.kind}:${review.decisionOwner.id}`,
          review.accessBoundary ?? "",
          review.scopeRevision,
        ].join("|")
      : `req:${review.requestId}`;
    let bucket = groups.get(key);
    if (!bucket) {
      bucket = [];
      groups.set(key, bucket);
    }
    bucket.push(review);
  }

  const items: DecisionQueueItem[] = [];
  for (const [groupKey, requests] of groups) {
    const sortedRequests = [...requests].sort(
      (a, b) => a.openedSequence - b.openedSequence,
    );
    const first = sortedRequests[0];
    if (!first) continue;
    const affectedSet = new Set<string>();
    for (const req of sortedRequests) {
      for (const objId of req.affectedObjectiveIds) affectedSet.add(objId);
    }
    const affectedObjectiveIds = [...affectedSet];
    const affectedRequiredCount = affectedObjectiveIds.filter((id) =>
      requiredObjectiveIds.has(id),
    ).length;

    items.push({
      groupKey,
      prerequisiteId: first.prerequisiteId,
      accessBoundary: first.accessBoundary,
      scopeRevision: first.scopeRevision,
      decisionOwner: first.decisionOwner,
      requestIds: sortedRequests.map((r) => r.requestId),
      affectedObjectiveIds,
      affectedRequiredCount,
      oldestOpenedSequence: first.openedSequence,
      requests: sortedRequests,
    });
  }

  return items.sort((a, b) => {
    if (b.affectedRequiredCount !== a.affectedRequiredCount) {
      return b.affectedRequiredCount - a.affectedRequiredCount;
    }
    return a.oldestOpenedSequence - b.oldestOpenedSequence;
  });
}

export function buildJournalSummaryView(
  journal: ReducedTaskJournal,
  scopeRevision?: string,
): JournalSummaryView | null {
  const targetRevision = scopeRevision ?? journal.activeScopeRevision;
  if (!targetRevision || !journal.runId) return null;
  const scope = journal.revisions[targetRevision];
  if (!scope) return null;

  const requiredObjectiveIds = new Set(
    scope.objectives
      .filter((obj) => obj.displayState !== "excluded")
      .map((obj) => obj.objectiveId),
  );
  const openReviews = scope.reviews.filter((r) => r.status === "open");

  const leadReviews = openReviews.filter(
    (r) => r.decisionOwner.kind === "lead",
  );
  const operatorReviews = openReviews.filter(
    (r) => r.decisionOwner.kind === "operator",
  );
  const otherReviews = openReviews.filter(
    (r) =>
      r.decisionOwner.kind !== "lead" && r.decisionOwner.kind !== "operator",
  );

  return {
    available: true,
    runId: journal.runId,
    scopeRevision: targetRevision,
    sequence: journal.headSequence,
    summary: scope.summary,
    leadDecisions: buildDecisionGroups(leadReviews, requiredObjectiveIds),
    operatorDecisions: buildDecisionGroups(
      operatorReviews,
      requiredObjectiveIds,
    ),
    otherDecisions: buildDecisionGroups(otherReviews, requiredObjectiveIds),
    objectives: scope.objectives.map((obj) => ({
      objectiveId: obj.objectiveId,
      title: obj.title,
      displayState: obj.displayState,
      needsDecision: obj.needsDecision,
      openRequestIds: [...obj.openRequestIds],
      settledUnits: obj.counts.settledUnits,
      inScopeUnits: obj.counts.inScopeUnits,
      blockedUnits: obj.counts.blockedUnits,
      excludedUnits: obj.counts.excludedUnits,
    })),
  };
}
