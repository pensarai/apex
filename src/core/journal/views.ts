import type {
  JournalParticipant,
  ReducedObjectiveState,
  ReducedReviewRequest,
  ReducedTaskJournal,
} from "./types";

export interface JournalSummaryView {
  available: true;
  runId: string;
  scopeRevision: string;
  sequence: number;
  objectives: Pick<
    ReducedObjectiveState,
    "objectiveId" | "title" | "displayState" | "counts"
  >[];
  decisions: Pick<
    ReducedReviewRequest,
    "requestId" | "decisionOwner" | "neededDecision" | "affectedObjectiveIds"
  >[];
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

export function buildJournalSummaryView(
  journal: ReducedTaskJournal,
  scopeRevision = journal.activeScopeRevision,
): JournalSummaryView | null {
  if (
    !scopeRevision ||
    !journal.runId ||
    !Object.hasOwn(journal.revisions, scopeRevision)
  )
    return null;
  const scope = journal.revisions[scopeRevision];
  return {
    available: true,
    runId: journal.runId,
    scopeRevision,
    sequence: journal.headSequence,
    objectives: scope.objectives.map(
      ({ objectiveId, title, displayState, counts }) => ({
        objectiveId,
        title,
        displayState,
        counts: { ...counts },
      }),
    ),
    decisions: scope.reviews
      .filter((review) => review.status === "open")
      .map(
        ({
          requestId,
          decisionOwner,
          neededDecision,
          affectedObjectiveIds,
        }) => ({
          requestId,
          decisionOwner: { ...decisionOwner },
          neededDecision,
          affectedObjectiveIds: [...affectedObjectiveIds],
        }),
      ),
  };
}
