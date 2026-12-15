import { z } from "zod";

export const AssignmentPolicySchema = z.enum(["fixed", "adaptive"]);
export type AssignmentPolicy = z.infer<typeof AssignmentPolicySchema>;

/**
 * `lead`: a prior signal worth confirming; `tested-clean`: an earlier run found
 * nothing, so a retest is worth less than a first test; `settled`: already
 * decided, nothing to gain.
 */
export const CheckEvidenceSchema = z.enum([
  "none",
  "lead",
  "conflicting",
  "tested-clean",
  "settled",
]);
export type CheckEvidence = z.infer<typeof CheckEvidenceSchema>;

export const UnresolvedCheckSchema = z.object({
  checkId: z.string().min(1),
  estimateMinutes: z.number().positive(),
  estimateCostUsd: z.number().nonnegative(),
  impact: z.number().int().min(1).max(5),
  evidence: CheckEvidenceSchema,
  /** A check whose clean result is the decisive negative for its surface. */
  negativeControl: z.boolean().optional(),
  /** Checks expected to prove the same weakness; only the first keeps full value. */
  causeId: z.string().min(1).optional(),
});
export type UnresolvedCheck = z.infer<typeof UnresolvedCheckSchema>;

export const AssignmentBudgetSchema = z.object({
  minutes: z.number().positive(),
  costUsd: z.number().positive(),
  workerCap: z.number().int().positive(),
});
export type AssignmentBudget = z.infer<typeof AssignmentBudgetSchema>;

export type SkipReason = "settled" | "over-budget";

export type AssignmentPlan = {
  policy: AssignmentPolicy;
  order: string[];
  skipped: { checkId: string; reason: SkipReason }[];
};

const REPEAT_CAUSE_WEIGHT = 0.25;

const EVIDENCE_WEIGHT: Record<CheckEvidence, number> = {
  none: 1,
  lead: 2,
  conflicting: 1.5,
  "tested-clean": 0.5,
  settled: 0,
};

/** Expected value per share of the remaining budget; a negative control counts as high impact. */
function score(check: UnresolvedCheck, budget: AssignmentBudget): number {
  const impact = check.negativeControl
    ? Math.max(check.impact, 4)
    : check.impact;
  const share =
    check.estimateMinutes / (budget.minutes * budget.workerCap) +
    check.estimateCostUsd / budget.costUsd;
  return (impact * EVIDENCE_WEIGHT[check.evidence]) / share;
}

/**
 * Orders unresolved checks for the lead's workers. `fixed` keeps the given
 * order and assigns every check, as the lead does today; `adaptive` drops
 * settled checks, ranks the rest by impact and evidence per unit of remaining
 * time and cost, and skips what the budget cannot cover.
 */
export function planCheckAssignment(
  policy: AssignmentPolicy,
  checks: readonly UnresolvedCheck[],
  budget: AssignmentBudget,
): AssignmentPlan {
  if (policy === "fixed") {
    return { policy, order: checks.map(({ checkId }) => checkId), skipped: [] };
  }
  const skipped: AssignmentPlan["skipped"] = [];
  const ranked = checks
    .filter((check) => {
      if (check.evidence !== "settled") return true;
      skipped.push({ checkId: check.checkId, reason: "settled" });
      return false;
    })
    .map((check, index) => ({ check, index, value: score(check, budget) }))
    .sort((a, b) => b.value - a.value || a.index - b.index);
  const seenCauses = new Set<string>();
  for (const entry of ranked) {
    const { causeId } = entry.check;
    if (!causeId) continue;
    if (seenCauses.has(causeId)) entry.value *= REPEAT_CAUSE_WEIGHT;
    seenCauses.add(causeId);
  }
  ranked.sort((a, b) => b.value - a.value || a.index - b.index);
  const order: string[] = [];
  let workerMinutes = 0;
  let costUsd = 0;
  const capacity = budget.minutes * budget.workerCap;
  for (const { check } of ranked) {
    if (
      workerMinutes + check.estimateMinutes > capacity ||
      costUsd + check.estimateCostUsd > budget.costUsd
    ) {
      skipped.push({ checkId: check.checkId, reason: "over-budget" });
      continue;
    }
    workerMinutes += check.estimateMinutes;
    costUsd += check.estimateCostUsd;
    order.push(check.checkId);
  }
  return { policy, order, skipped };
}

export const ObjectiveAssignmentSchema = z.object({
  policy: AssignmentPolicySchema,
  budget: AssignmentBudgetSchema,
  /** One per objective, keyed by {@link objectiveCheckId}. */
  checks: z.array(UnresolvedCheckSchema),
});
export type ObjectiveAssignment = z.infer<typeof ObjectiveAssignmentSchema>;

export function objectiveCheckId(targetId: string, objectiveIndex: number) {
  return `${targetId}#${objectiveIndex}`;
}
