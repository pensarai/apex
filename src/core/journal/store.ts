import type {
  AdmittedObjective,
  AssignmentStatus,
  EvidenceRef,
  JournalEntry,
  JournalParticipant,
  JournalVerdict,
  ReducedTaskJournal,
  ReviewDisposition,
} from "./types";
import type {
  JournalCloseoutCheck,
  JournalObjectiveDetailView,
  JournalPendingNotice,
  JournalSummaryView,
} from "./views";

export type JournalErrorCode =
  | "unauthorized"
  | "revision-conflict"
  | "source-event-conflict"
  | "not-found"
  | "closed"
  | "invalid-state";

export type JournalWriteResult<T = undefined> =
  | {
      ok: true;
      sequence: number;
      entityRevision?: number;
      deduplicated: boolean;
      entry: JournalEntry;
      data?: T;
    }
  | {
      ok: false;
      code: JournalErrorCode;
      message: string;
      currentRevision?: number;
      currentOwner?: JournalParticipant;
    };

export interface JournalCommandBase {
  caller: JournalParticipant;
  runId: string;
  scopeRevision: string;
  eventId: string;
  timestamp?: string;
}

export interface AdmitScopeCommand extends JournalCommandBase {
  objectives: AdmittedObjective[];
  supersedesRevision?: string | null;
}

export interface RecordAssignmentCommand extends JournalCommandBase {
  assignmentId: string;
  objectiveId: string;
  unitIds: string[];
  workerId: string;
  workerSessionId?: string;
  attemptId: string;
  generation: number;
  expectedEntityRevision: number;
  status: AssignmentStatus;
  untestedReason?: string | null;
}

export interface RecordOutcomeCommand extends JournalCommandBase {
  unitId: string;
  objectiveId?: string;
  attemptId?: string | null;
  observationId?: string | null;
  verdict: JournalVerdict;
  settled: boolean;
  blocker?: string | null;
  untestedReason?: string | null;
  evidenceRefs?: EvidenceRef[];
  legacyInvalid?: boolean;
}

export interface OpenReviewCommand extends JournalCommandBase {
  requestId: string;
  affectedObjectiveIds: string[];
  affectedUnitIds?: string[];
  triggeringEventId?: string | null;
  prerequisiteId?: string | null;
  accessBoundary?: string | null;
  reason: string;
  question: string;
  neededDecision: string;
  decisionOwner: JournalParticipant;
  evidenceRefs?: EvidenceRef[];
}

export interface AnswerOrReferReviewCommand extends JournalCommandBase {
  requestId: string;
  expectedRequestRevision: number;
  reply: string;
  nextOwner: JournalParticipant;
  evidenceRefs?: EvidenceRef[];
}

export interface CloseOrWithdrawReviewCommand extends JournalCommandBase {
  requestId: string;
  expectedRequestRevision: number;
  disposition: ReviewDisposition;
  reason: string;
}

export type JournalUnavailable = {
  available: false;
  state: "journal-unavailable";
  runId: string;
  reason: string;
};

export type JournalAvailability =
  | JournalUnavailable
  | {
      available: true;
      state: "available";
      runId: string;
      journal: ReducedTaskJournal;
    };

export interface JournalChangesPage {
  available: true;
  runId: string;
  afterSequence: number;
  upperBoundSequence: number;
  entries: JournalEntry[];
  hasMore: boolean;
  nextCursor: number | null;
}

export interface TaskJournalStore {
  admitScope(cmd: AdmitScopeCommand): Promise<JournalWriteResult>;
  recordAssignment(cmd: RecordAssignmentCommand): Promise<JournalWriteResult>;
  recordOutcome(cmd: RecordOutcomeCommand): Promise<JournalWriteResult>;
  openReview(cmd: OpenReviewCommand): Promise<JournalWriteResult>;
  answerOrReferReview(
    cmd: AnswerOrReferReviewCommand,
  ): Promise<JournalWriteResult>;
  closeOrWithdrawReview(
    cmd: CloseOrWithdrawReviewCommand,
  ): Promise<JournalWriteResult>;
  inspectRun(
    runId: string,
    caller: JournalParticipant,
  ): Promise<JournalAvailability>;
  readSummary(
    runId: string,
    caller: JournalParticipant,
    opts?: { scopeRevision?: string },
  ): Promise<JournalSummaryView | JournalUnavailable>;
  readObjectiveDetail(
    runId: string,
    caller: JournalParticipant,
    objectiveId: string,
    opts?: { scopeRevision?: string },
  ): Promise<JournalObjectiveDetailView | JournalUnavailable>;
  readChanges(
    runId: string,
    caller: JournalParticipant,
    opts: { afterSequence: number; upToSequence?: number; limit?: number },
  ): Promise<JournalChangesPage | JournalUnavailable>;
  listEntries(
    runId: string,
    caller: JournalParticipant,
    opts?: { afterSequence?: number; limit?: number },
  ): Promise<JournalEntry[]>;
  peekPendingNotice(
    runId: string,
    recipient: JournalParticipant,
  ): Promise<JournalPendingNotice>;
  acknowledgeNotice(
    runId: string,
    recipient: JournalParticipant,
    throughSequence: number,
  ): Promise<{ acknowledgedSequence: number; remainingPending: boolean }>;
  checkCloseout(
    runId: string,
    reviewedSequence: number,
  ): Promise<JournalCloseoutCheck>;
  close(): Promise<void> | void;
}
