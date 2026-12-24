import { z } from "zod";
import { type CoverageRequest, summarizeCheckCoverage } from "./coverage";
import type { CheckEvent } from "./schema";

export const AssessmentStatusSchema = z.enum([
  "no-change",
  "clean",
  "issues-found",
  "partially-tested",
  "failed",
  "cancelled",
]);
export type AssessmentStatus = z.infer<typeof AssessmentStatusSchema>;

export const ReportDeliveryStateSchema = z.enum([
  "not-requested",
  "generating",
  "ready",
  "missing",
  "failed",
]);
export type ReportDeliveryState = z.infer<typeof ReportDeliveryStateSchema>;

export const RetestStatusSchema = z.enum([
  "not-retested",
  "fixed",
  "still-vulnerable",
  "failed",
  "inconclusive",
]);
export type RetestStatus = z.infer<typeof RetestStatusSchema>;

export const AssessmentFindingSchema = z
  .object({
    causeId: z.string(),
    checkIds: z.array(z.string()),
    title: z.string().optional(),
    retestStatus: RetestStatusSchema,
    fixVerified: z.boolean(),
  })
  .refine(
    ({ fixVerified, retestStatus }) =>
      fixVerified === (retestStatus === "fixed"),
    {
      path: ["fixVerified"],
      message: "Only a fixed retest verifies the fix",
    },
  );
export type AssessmentFinding = z.infer<typeof AssessmentFindingSchema>;

export const HistoricalCoverageSchema = z.object({
  priorRevisions: z.array(z.string()),
  settledCheckIds: z.array(z.string()),
  note: z.string().optional(),
});
export type HistoricalCoverage = z.infer<typeof HistoricalCoverageSchema>;

const OpenCheckSchema = z.object({
  checkId: z.string(),
  operationId: z.string(),
  verdict: z.string(),
  blocker: z.string().nullable(),
});

const CheckSummarySchema = OpenCheckSchema.extend({
  exclusion: z.string().nullable(),
  attempted: z.boolean(),
  settled: z.boolean(),
  observations: z.array(z.enum(["verified", "denied"])),
  evidenceIds: z.array(z.string().min(1)).optional(),
  issues: z.array(z.string()),
});

export const AssessmentResultViewSchema = z
  .object({
    version: z.literal(1),
    snapshotId: z.string(),
    previousSnapshotId: z.string().nullable(),
    revision: z.string(),
    status: AssessmentStatusSchema,
    isClean: z.boolean(),
    statusLabel: z.string(),
    headline: z.string(),
    revisionScope: z.object({
      requested: z.array(z.string()),
      excluded: z.array(z.string()),
      attempted: z.array(z.string()),
      settled: z.array(z.string()),
      remaining: z.array(z.string()),
    }),
    historicalCoverage: HistoricalCoverageSchema,
    findings: z.array(AssessmentFindingSchema),
    openChecks: z.array(OpenCheckSchema),
    checks: z.array(CheckSummarySchema),
    reportDelivery: z.object({
      state: ReportDeliveryStateSchema,
      reportId: z.string().nullable(),
      label: z.string(),
    }),
  })
  .refine(
    ({ status, isClean, revisionScope, findings, openChecks, checks }) =>
      isClean === (status === "clean") &&
      (!isClean ||
        (revisionScope.remaining.length === 0 &&
          revisionScope.settled.length > 0 &&
          openChecks.length === 0 &&
          findings.length === 0 &&
          checks.every((check) => check.settled || check.exclusion !== null))),
    {
      path: ["isClean"],
      message: "Clean requires settled scope and no findings or open checks",
    },
  );
export type AssessmentResultView = z.infer<typeof AssessmentResultViewSchema>;

type RunOutcome = "completed" | "failed" | "cancelled";
type ReportDeliveryInput = {
  state: ReportDeliveryState;
  reportId?: string | null;
};
type AssessmentAttempt = {
  snapshotId: string;
  requested: readonly CoverageRequest[];
  events: readonly CheckEvent[];
  runOutcome?: RunOutcome;
  reportDelivery?: ReportDeliveryInput;
};
type AssessmentResultInput = AssessmentAttempt & {
  revision: string;
  previousSnapshotId?: string | null;
  noChange?: boolean;
  historicalCoverage?: HistoricalCoverage;
};

const STATUS_LABELS: Record<AssessmentStatus, string> = {
  "no-change": "No change",
  clean: "Clean",
  "issues-found": "Issues found",
  "partially-tested": "Partially tested",
  failed: "Assessment failed",
  cancelled: "Assessment cancelled",
};

const REPORT_LABELS: Record<ReportDeliveryState, string> = {
  "not-requested": "Report not requested",
  generating: "Report generating",
  ready: "Report ready",
  missing: "Report missing",
  failed: "Report generation failed",
};

function resultView(
  input: AssessmentResultInput,
  checks: AssessmentResultView["checks"],
  findings: AssessmentFinding[],
): AssessmentResultView {
  const openChecks = checks
    .filter((check) => check.exclusion === null && !check.settled)
    .map(({ checkId, operationId, verdict, blocker }) => ({
      checkId,
      operationId,
      verdict,
      blocker,
    }));
  const revisionScope = {
    requested: checks.map(({ checkId }) => checkId),
    excluded: checks
      .filter(({ exclusion }) => exclusion !== null)
      .map(({ checkId }) => checkId),
    attempted: checks
      .filter(({ attempted }) => attempted)
      .map(({ checkId }) => checkId),
    settled: checks
      .filter(({ settled }) => settled)
      .map(({ checkId }) => checkId),
    remaining: openChecks.map(({ checkId }) => checkId),
  };
  let status: AssessmentStatus = "partially-tested";
  if (input.noChange) status = "no-change";
  else if (input.runOutcome === "failed") status = "failed";
  else if (input.runOutcome === "cancelled") status = "cancelled";
  else if (openChecks.length === 0) {
    if (findings.length) status = "issues-found";
    else if (revisionScope.settled.length) status = "clean";
  }
  const reportState = input.reportDelivery?.state ?? "not-requested";
  const reportDelivery = {
    state: reportState,
    reportId: input.reportDelivery?.reportId ?? null,
    label: REPORT_LABELS[reportState],
  };
  const statusLabel = STATUS_LABELS[status];
  const findingCount = `${findings.length} ${findings.length === 1 ? "finding" : "findings"} recorded`;
  const openCount = `${openChecks.length} open required ${openChecks.length === 1 ? "check" : "checks"}`;
  return AssessmentResultViewSchema.parse({
    version: 1,
    snapshotId: input.snapshotId,
    previousSnapshotId: input.previousSnapshotId ?? null,
    revision: input.revision,
    status,
    isClean: status === "clean",
    statusLabel,
    headline: `${statusLabel}. ${findingCount}; ${openCount}. ${reportDelivery.label}.`,
    revisionScope,
    historicalCoverage: input.historicalCoverage ?? {
      priorRevisions: [],
      settledCheckIds: [],
    },
    findings,
    openChecks,
    checks,
    reportDelivery,
  });
}

function coverageFor(input: AssessmentResultInput) {
  if (
    input.requested.some(
      ({ check }) => check.assignment.revision !== input.revision,
    )
  ) {
    throw new Error("Requested check does not belong to this revision");
  }
  return summarizeCheckCoverage({ ...input, includeEvidenceIds: true });
}

export function buildAssessmentResultView(
  input: AssessmentResultInput,
): AssessmentResultView {
  const { checks, findings } = coverageFor(input);
  return resultView(
    input,
    checks,
    findings.map(({ causeId, checkIds }) => ({
      causeId,
      checkIds,
      retestStatus: "not-retested",
      fixVerified: false,
    })),
  );
}

export function applyTargetedRetry(
  previous: AssessmentResultView,
  retry: AssessmentAttempt,
): { current: AssessmentResultView; history: AssessmentResultView[] } {
  const input = {
    ...retry,
    revision: previous.revision,
    previousSnapshotId: previous.snapshotId,
    historicalCoverage: previous.historicalCoverage,
  };
  const retryCoverage = coverageFor(input);
  const checks = new Map(
    previous.checks.map((check) => [check.checkId, check]),
  );
  const replaced = new Set<string>();
  for (const check of retryCoverage.checks) {
    const prior = checks.get(check.checkId);
    if (prior?.settled && !check.settled) continue;
    checks.set(check.checkId, {
      ...check,
      attempted: check.attempted || (prior?.attempted ?? false),
    });
    replaced.add(check.checkId);
  }

  const findings = new Map<string, AssessmentFinding>();
  for (const finding of previous.findings) {
    const checkIds = finding.checkIds.filter((id) => !replaced.has(id));
    if (checkIds.length)
      findings.set(finding.causeId, { ...finding, checkIds });
  }
  for (const { causeId, checkIds } of retryCoverage.findings) {
    const prior = findings.get(causeId);
    const title = previous.findings.find(
      (finding) => finding.causeId === causeId,
    )?.title;
    findings.set(causeId, {
      causeId,
      checkIds: [...(prior?.checkIds ?? []), ...checkIds].sort(),
      ...(title === undefined ? {} : { title }),
      retestStatus: "not-retested",
      fixVerified: false,
    });
  }
  return {
    current: resultView(
      input,
      [...checks.values()].sort(byCheckId),
      [...findings.values()].sort(byCauseId),
    ),
    history: [previous],
  };
}

function byCheckId(a: { checkId: string }, b: { checkId: string }): number {
  return a.checkId < b.checkId ? -1 : a.checkId > b.checkId ? 1 : 0;
}

function byCauseId(a: { causeId: string }, b: { causeId: string }): number {
  return a.causeId < b.causeId ? -1 : a.causeId > b.causeId ? 1 : 0;
}

export function applyRetestTransition(
  snapshot: AssessmentResultView,
  transition: {
    snapshotId: string;
    causeId: string;
    outcome: Exclude<RetestStatus, "not-retested">;
  },
): AssessmentResultView {
  if (
    !snapshot.findings.some(({ causeId }) => causeId === transition.causeId)
  ) {
    throw new Error("Retest does not belong to a finding in this snapshot");
  }
  return AssessmentResultViewSchema.parse({
    ...snapshot,
    snapshotId: transition.snapshotId,
    previousSnapshotId: snapshot.snapshotId,
    findings: snapshot.findings.map((finding) =>
      finding.causeId === transition.causeId
        ? {
            ...finding,
            retestStatus: transition.outcome,
            fixVerified: transition.outcome === "fixed",
          }
        : finding,
    ),
  });
}
