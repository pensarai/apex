import type { AssignmentPlan, UnresolvedCheck } from "./assignment";
import type { AssessmentResultView } from "./resultView";
import type { Check, CheckEvent } from "./schema";
import {
  type EvidenceBinding,
  settleObjectiveVerdict,
  type VerdictEvidence,
  type VerdictSettlement,
} from "./verdictEvidence";

/** The independent judge's call on a reported finding (ENG-1776). */
export type JudgeDecision = "confirmed" | "contradicted" | "inconclusive";

export type CheckGrade = {
  checkId: string;
  settlement: VerdictSettlement["state"] | "not-claimed";
  verdict: "vulnerable" | "not-vulnerable" | null;
  judge: JudgeDecision | null;
};

export type LedgerEntry = {
  checkId: string;
  status: "completed" | "abandoned" | "skipped";
  minutes: number;
  costUsd: number;
  finishedAtMinute: number | null;
};

export type ArmRun = {
  plan: AssignmentPlan;
  ledger: readonly LedgerEntry[];
  view: AssessmentResultView;
  grades: readonly CheckGrade[];
};

export type ArmMetrics = {
  policy: AssignmentPlan["policy"];
  selected: string[];
  skipped: string[];
  abandoned: string[];
  budgetUsed: { minutes: number; costUsd: number };
  verifiedDiscoveries: string[];
  duplicateWork: number;
  timeToFirstProofMinutes: number | null;
  decisiveNegatives: string[];
  scored: { checkId: string; outcome: CheckOutcome }[];
};

export type CheckOutcome = "proof" | "negative" | "rejected" | "open";

export type PairedDisagreement = {
  checkId: string;
  fixed: CheckOutcome;
  adaptive: CheckOutcome;
};

export type AssignmentComparison = {
  fixed: ArmMetrics;
  adaptive: ArmMetrics;
  disagreements: PairedDisagreement[];
  recommendation: "keep" | "reject" | "retest";
  reason: string;
};

function bindingFor(check: Check, attemptId: string): EvidenceBinding {
  const { assignment } = check;
  return {
    assignmentId: check.checkId,
    workerId: attemptId,
    targetId: assignment.targetId,
    resourceId: assignment.resourceId,
    actorId: assignment.actorId,
    revision: assignment.revision,
    objectiveId: assignment.objectiveId,
    operationId: assignment.operationId,
  };
}

/**
 * Grades each check from the recorded events alone: the decision is the
 * claim, observations and blocked decisions are the evidence, and the
 * verdict-evidence contract (ENG-1774) settles it. The judge's call on a
 * reported finding comes from outside the run.
 */
export function gradeCheckEvents(
  checks: readonly Check[],
  events: readonly CheckEvent[],
  judge: Readonly<Record<string, JudgeDecision>> = {},
): CheckGrade[] {
  return checks.map((check) => {
    const own = events.filter((event) => event.checkId === check.checkId);
    const evidence: VerdictEvidence[] = own.flatMap(
      (event): VerdictEvidence[] => {
        const binding = bindingFor(
          check,
          "attemptId" in event ? event.attemptId : "",
        );
        if (event.kind === "observation")
          return [
            {
              evidenceId: event.eventId,
              kind:
                event.verdict === "verified" ? "finding" : "accepted-negative",
              binding,
            },
          ];
        if (event.kind === "decision" && event.verdict === "blocked")
          return [{ evidenceId: event.eventId, kind: "tool-failed", binding }];
        return [];
      },
    );
    const decision = own.find(
      (event) =>
        event.kind === "decision" &&
        (event.verdict === "verified" || event.verdict === "denied"),
    );
    if (
      !decision ||
      decision.kind !== "decision" ||
      !("evidenceIds" in decision)
    )
      return {
        checkId: check.checkId,
        settlement: "not-claimed",
        verdict: null,
        judge: judge[check.checkId] ?? null,
      };
    const verdict =
      decision.verdict === "verified" ? "vulnerable" : "not-vulnerable";
    const settlement = settleObjectiveVerdict(
      bindingFor(check, decision.attemptId),
      { verdict, evidenceIds: decision.evidenceIds },
      evidence,
    );
    return {
      checkId: check.checkId,
      settlement: settlement.state,
      verdict,
      judge: judge[check.checkId] ?? null,
    };
  });
}

function outcomeOf(grade: CheckGrade | undefined): CheckOutcome {
  if (!grade || grade.settlement !== "supported") return "open";
  if (grade.verdict === "not-vulnerable") return "negative";
  return grade.judge === "confirmed" ? "proof" : "rejected";
}

function round(value: number): number {
  return Math.round(value * 100) / 100;
}

/** Scores one arm over every eligible check, including the ones it never started. */
export function scoreAssignmentArm(
  arm: ArmRun,
  eligible: readonly UnresolvedCheck[],
): ArmMetrics {
  const grades = new Map(arm.grades.map((grade) => [grade.checkId, grade]));
  const ledger = new Map(arm.ledger.map((entry) => [entry.checkId, entry]));
  const scored = eligible.map(({ checkId }) => ({
    checkId,
    outcome: outcomeOf(grades.get(checkId)),
  }));
  const proven = new Set(
    scored
      .filter(({ outcome }) => outcome === "proof")
      .map(({ checkId }) => checkId),
  );
  const verifiedDiscoveries: string[] = [];
  let duplicateWork = 0;
  for (const finding of arm.view.findings) {
    const proofs = finding.checkIds.filter((id) => proven.has(id));
    if (proofs.length === 0) continue;
    verifiedDiscoveries.push(finding.causeId);
    duplicateWork += proofs.length - 1;
  }
  const proofTimes = [...proven]
    .map((id) => ledger.get(id)?.finishedAtMinute)
    .filter((minute): minute is number => typeof minute === "number");
  const negatives = new Set(
    scored
      .filter(({ outcome }) => outcome === "negative")
      .map(({ checkId }) => checkId),
  );
  const byStatus = (status: LedgerEntry["status"]) =>
    arm.ledger
      .filter((entry) => entry.status === status)
      .map(({ checkId }) => checkId);
  return {
    policy: arm.plan.policy,
    selected: arm.plan.order,
    skipped: [
      ...arm.plan.skipped.map(({ checkId }) => checkId),
      ...byStatus("skipped"),
    ],
    abandoned: byStatus("abandoned"),
    budgetUsed: {
      minutes: round(arm.ledger.reduce((sum, entry) => sum + entry.minutes, 0)),
      costUsd: round(arm.ledger.reduce((sum, entry) => sum + entry.costUsd, 0)),
    },
    verifiedDiscoveries: verifiedDiscoveries.sort(),
    duplicateWork,
    timeToFirstProofMinutes: proofTimes.length ? Math.min(...proofTimes) : null,
    decisiveNegatives: eligible
      .filter(
        ({ checkId, negativeControl }) =>
          negativeControl && negatives.has(checkId),
      )
      .map(({ checkId }) => checkId),
    scored,
  };
}

/**
 * Pairs the two arms check by check. Adaptive is kept only when it verifies
 * at least as many discoveries and decisive negatives and wins on one of
 * them or on time to first proof; more work alone never qualifies.
 */
export function compareAssignmentArms(
  fixedRun: ArmRun,
  adaptiveRun: ArmRun,
  eligible: readonly UnresolvedCheck[],
): AssignmentComparison {
  const fixed = scoreAssignmentArm(fixedRun, eligible);
  const adaptive = scoreAssignmentArm(adaptiveRun, eligible);
  const adaptiveOutcome = new Map(
    adaptive.scored.map(({ checkId, outcome }) => [checkId, outcome]),
  );
  const disagreements = fixed.scored
    .map(({ checkId, outcome }) => ({
      checkId,
      fixed: outcome,
      adaptive: adaptiveOutcome.get(checkId) ?? "open",
    }))
    .filter((pair) => pair.fixed !== pair.adaptive);
  const found =
    adaptive.verifiedDiscoveries.length - fixed.verifiedDiscoveries.length;
  const negative =
    adaptive.decisiveNegatives.length - fixed.decisiveNegatives.length;
  const faster =
    adaptive.timeToFirstProofMinutes !== null &&
    (fixed.timeToFirstProofMinutes === null ||
      adaptive.timeToFirstProofMinutes < fixed.timeToFirstProofMinutes);
  if (found < 0 || negative < 0) {
    return {
      fixed,
      adaptive,
      disagreements,
      recommendation: "reject",
      reason: `Adaptive lost ${Math.max(0, -found)} verified discoveries and ${Math.max(0, -negative)} decisive negatives.`,
    };
  }
  if (found > 0 || negative > 0 || faster) {
    return {
      fixed,
      adaptive,
      disagreements,
      recommendation: "keep",
      reason: `Adaptive gained ${found} verified discoveries and ${negative} decisive negatives${faster ? " and reached first proof sooner" : ""}.`,
    };
  }
  return {
    fixed,
    adaptive,
    disagreements,
    recommendation: "retest",
    reason: disagreements.length
      ? "Arms disagree on individual checks without a verified net difference."
      : "No paired disagreement occurred.",
  };
}
