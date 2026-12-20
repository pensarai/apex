import { z } from "zod";

export const JOURNAL_SCHEMA_VERSION = 1 as const;

export const JournalParticipantKindSchema = z.enum([
  "host",
  "lead",
  "worker",
  "operator",
]);
export type JournalParticipantKind = z.infer<
  typeof JournalParticipantKindSchema
>;

export const JournalParticipantSchema = z
  .object({
    kind: JournalParticipantKindSchema,
    id: z.string().min(1),
  })
  .strict();
export type JournalParticipant = z.infer<typeof JournalParticipantSchema>;

export const JournalVerdictSchema = z.enum([
  "verified",
  "denied",
  "excluded",
  "blocked",
  "not-tested",
  "unresolved",
  "unknown",
]);
export type JournalVerdict = z.infer<typeof JournalVerdictSchema>;

export const ObjectiveDisplayStateSchema = z.enum([
  "needs-review",
  "excluded",
  "complete",
  "blocked",
  "in-progress",
  "incomplete",
  "unstarted",
]);
export type ObjectiveDisplayState = z.infer<typeof ObjectiveDisplayStateSchema>;

export const AssignmentStatusSchema = z.enum([
  "assigned",
  "active",
  "finished",
  "failed",
  "superseded",
]);
export type AssignmentStatus = z.infer<typeof AssignmentStatusSchema>;

export const ReviewDispositionSchema = z.enum([
  "confirmed",
  "withdrawn",
  "superseded",
  "incomplete-final",
]);
export type ReviewDisposition = z.infer<typeof ReviewDispositionSchema>;

export const EvidenceRefSchema = z
  .object({
    id: z.string().min(1),
    kind: z.string().min(1),
    label: z.string().max(240).optional(),
    uri: z.string().max(1024).optional(),
    trusted: z.boolean().default(true),
  })
  .strict();
export type EvidenceRef = z.infer<typeof EvidenceRefSchema>;

export const AdmittedObjectiveSchema = z
  .object({
    objectiveId: z.string(),
    title: z.string().min(1).max(300),
    acceptanceCriteriaRef: z.string().min(1).max(500),
    requiredUnitIds: z.array(z.string()),
    policyExclusion: z
      .object({
        reason: z.string().min(1).max(500),
      })
      .strict()
      .nullable()
      .default(null),
    unitExclusions: z.record(z.string(), z.string().min(1)).default({}),
    legacyInvalid: z.boolean().default(false),
  })
  .strict();
export type AdmittedObjective = z.infer<typeof AdmittedObjectiveSchema>;

const JournalEntryBaseSchema = z.object({
  schemaVersion: z.literal(JOURNAL_SCHEMA_VERSION),
  runId: z.string().min(1),
  sequence: z.number().int().positive(),
  eventId: z.string().min(1),
  source: JournalParticipantSchema,
  scopeRevision: z.string().min(1),
  timestamp: z.string().min(1),
});

export const ScopeAdmittedEntrySchema = JournalEntryBaseSchema.extend({
  kind: z.literal("scope-admitted"),
  objectives: z.array(AdmittedObjectiveSchema),
  supersedesRevision: z.string().min(1).nullable().default(null),
}).strict();
export type ScopeAdmittedEntry = z.infer<typeof ScopeAdmittedEntrySchema>;

export const AssignmentRecordedEntrySchema = JournalEntryBaseSchema.extend({
  kind: z.literal("assignment-recorded"),
  assignmentId: z.string().min(1),
  objectiveId: z.string().min(1),
  unitIds: z.array(z.string()),
  workerId: z.string().min(1),
  workerSessionId: z.string().min(1).optional(),
  attemptId: z.string().min(1),
  generation: z.number().int().positive(),
  entityRevision: z.number().int().positive(),
  status: AssignmentStatusSchema,
  untestedReason: z.string().max(500).nullable().default(null),
}).strict();
export type AssignmentRecordedEntry = z.infer<
  typeof AssignmentRecordedEntrySchema
>;

export const OutcomeRecordedEntrySchema = JournalEntryBaseSchema.extend({
  kind: z.literal("outcome-recorded"),
  unitId: z.string(),
  objectiveId: z.string().optional(),
  attemptId: z.string().min(1).nullable().default(null),
  observationId: z.string().min(1).nullable().default(null),
  verdict: JournalVerdictSchema,
  settled: z.boolean(),
  blocker: z.string().max(500).nullable().default(null),
  untestedReason: z.string().max(500).nullable().default(null),
  evidenceRefs: z.array(EvidenceRefSchema).default([]),
  legacyInvalid: z.boolean().default(false),
}).strict();
export type OutcomeRecordedEntry = z.infer<typeof OutcomeRecordedEntrySchema>;

export const ReviewOpenedEntrySchema = JournalEntryBaseSchema.extend({
  kind: z.literal("review-opened"),
  requestId: z.string().min(1),
  requestRevision: z.number().int().positive(),
  affectedObjectiveIds: z.array(z.string().min(1)).min(1),
  affectedUnitIds: z.array(z.string().min(1)).default([]),
  triggeringEventId: z.string().min(1).nullable().default(null),
  prerequisiteId: z.string().min(1).nullable().default(null),
  accessBoundary: z.string().min(1).nullable().default(null),
  reason: z.string().min(1).max(500),
  question: z.string().min(1).max(2000),
  neededDecision: z.string().min(1).max(500),
  decisionOwner: JournalParticipantSchema,
  evidenceRefs: z.array(EvidenceRefSchema).default([]),
}).strict();
export type ReviewOpenedEntry = z.infer<typeof ReviewOpenedEntrySchema>;

export const ReviewAnsweredEntrySchema = JournalEntryBaseSchema.extend({
  kind: z.literal("review-answered"),
  requestId: z.string().min(1),
  requestRevision: z.number().int().positive(),
  reply: z.string().min(1).max(2000),
  nextOwner: JournalParticipantSchema,
  evidenceRefs: z.array(EvidenceRefSchema).default([]),
}).strict();
export type ReviewAnsweredEntry = z.infer<typeof ReviewAnsweredEntrySchema>;

export const ReviewClosedEntrySchema = JournalEntryBaseSchema.extend({
  kind: z.literal("review-closed"),
  requestId: z.string().min(1),
  requestRevision: z.number().int().positive(),
  disposition: ReviewDispositionSchema,
  reason: z.string().min(1).max(500),
}).strict();
export type ReviewClosedEntry = z.infer<typeof ReviewClosedEntrySchema>;

export const JournalEntrySchema = z.discriminatedUnion("kind", [
  ScopeAdmittedEntrySchema,
  AssignmentRecordedEntrySchema,
  OutcomeRecordedEntrySchema,
  ReviewOpenedEntrySchema,
  ReviewAnsweredEntrySchema,
  ReviewClosedEntrySchema,
]);
export type JournalEntry = z.infer<typeof JournalEntrySchema>;

export type JournalIntegrityIssueKind =
  | "conflicting-source-event"
  | "sequence-gap"
  | "unadmitted-scope"
  | "stale-generation"
  | "invalid-legacy-record"
  | "untrusted-evidence"
  | "stale-review-reply";

export interface JournalIntegrityIssue {
  kind: JournalIntegrityIssueKind;
  sequence: number;
  eventId?: string;
  message: string;
}

export interface ReducedUnitState {
  unitId: string;
  excluded: boolean;
  exclusionReason: string | null;
  verdict: JournalVerdict;
  settled: boolean;
  conflictingEvidence: boolean;
  untrustedEvidence: boolean;
  blocker: string | null;
  untestedReasons: string[];
  attempted: boolean;
  activeAttempt: boolean;
  endedWithoutDecision: boolean;
  attemptIds: string[];
  observationIds: string[];
  evidenceRefs: EvidenceRef[];
  legacyInvalid: boolean;
}

export interface ReducedAssignmentState {
  assignmentId: string;
  objectiveId: string;
  unitIds: string[];
  workerId: string;
  workerSessionId?: string;
  attemptId: string;
  generation: number;
  entityRevision: number;
  status: AssignmentStatus;
  untestedReason: string | null;
}

export interface ReducedReviewReply {
  sequence: number;
  eventId: string;
  requestRevision: number;
  author: JournalParticipant;
  reply: string;
  nextOwner: JournalParticipant;
  evidenceRefs: EvidenceRef[];
  timestamp: string;
}

export interface ReducedReviewRequest {
  requestId: string;
  scopeRevision: string;
  requestRevision: number;
  status: "open" | "closed";
  disposition: ReviewDisposition | null;
  closeReason: string | null;
  affectedObjectiveIds: string[];
  affectedUnitIds: string[];
  triggeringEventId: string | null;
  prerequisiteId: string | null;
  accessBoundary: string | null;
  reason: string;
  question: string;
  neededDecision: string;
  openedBy: JournalParticipant;
  decisionOwner: JournalParticipant;
  evidenceRefs: EvidenceRef[];
  replies: ReducedReviewReply[];
  openedAt: string;
  openedSequence: number;
  updatedSequence: number;
}

export interface ReducedObjectiveCounts {
  totalUnits: number;
  inScopeUnits: number;
  settledUnits: number;
  blockedUnits: number;
  excludedUnits: number;
  openUnits: number;
  needsReviewUnits: number;
}

export interface ReducedObjectiveState {
  objectiveId: string;
  title: string;
  acceptanceCriteriaRef: string;
  displayState: ObjectiveDisplayState;
  needsDecision: boolean;
  openRequestIds: string[];
  exclusionReason: string | null;
  needsReviewReasons: string[];
  untestedReasons: string[];
  counts: ReducedObjectiveCounts;
  units: ReducedUnitState[];
  assignments: ReducedAssignmentState[];
  legacyInvalid: boolean;
}

export interface ReducedScopeSummary {
  required: number;
  complete: number;
  blocked: number;
  inProgress: number;
  incomplete: number;
  unstarted: number;
  needsReview: number;
  excluded: number;
  pendingDecisions: number;
  completeRun: boolean;
}

export interface ReducedScopeRevision {
  scopeRevision: string;
  supersedesRevision: string | null;
  admittedSequence: number;
  objectives: ReducedObjectiveState[];
  unmatchedLegacyUnits: ReducedUnitState[];
  reviews: ReducedReviewRequest[];
  summary: ReducedScopeSummary;
}

export interface ReducedTaskJournal {
  schemaVersion: typeof JOURNAL_SCHEMA_VERSION;
  runId: string | null;
  headSequence: number;
  lastContiguousSequence: number;
  activeScopeRevision: string | null;
  revisions: Record<string, ReducedScopeRevision>;
  revisionOrder: string[];
  integrityIssues: JournalIntegrityIssue[];
  sequenceGaps: Array<{ expectedSequence: number; actualSequence: number }>;
}

export interface ExternalUnitCoverage {
  unitId: string;
  verdict: JournalVerdict;
  settled: boolean;
  excluded?: boolean;
  blocker?: string | null;
}

export interface JournalCoverageDiff {
  scopeRevision: string;
  sequence: number;
  matches: boolean;
  differences: string[];
}
