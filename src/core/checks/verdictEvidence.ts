import type { CheckAssignment } from "./schema";

/** Who produced an observation, for which assignment, on what, as whom, at which revision, for which objective and operation. */
export type EvidenceBinding = { assignmentId: string; workerId: string } & Pick<
  CheckAssignment,
  | "targetId"
  | "resourceId"
  | "operationId"
  | "actorId"
  | "revision"
  | "objectiveId"
>;

export type BindingField = keyof EvidenceBinding;

const BINDING_FIELDS = [
  "assignmentId",
  "workerId",
  "targetId",
  "resourceId",
  "actorId",
  "revision",
  "objectiveId",
  "operationId",
] as const satisfies readonly BindingField[];

/**
 * - `finding`: a filed finding.
 * - `accepted-negative`: requests the target accepted and processed showed no weakness.
 * - `denial`: the target refused the operation; a negative only with `controlId`.
 * - `control`: the same operation and resource accepted for a permitted actor.
 * - `identity-expired` / `tool-failed`: the attempt shows nothing about the target.
 */
export type VerdictEvidence = {
  evidenceId: string;
  binding: EvidenceBinding;
} & (
  | { kind: "finding" | "accepted-negative" | "control" }
  | { kind: "denial"; controlId?: string }
  | { kind: "identity-expired" | "tool-failed" }
);

export type ObjectiveClaim = {
  verdict: "vulnerable" | "not-vulnerable";
  evidenceIds: readonly string[];
};

export type MissingProof = BindingField | "evidence" | "finding" | "control";

export type VerdictSettlement =
  | {
      state: "supported";
      verdict: ObjectiveClaim["verdict"];
      settledBy: string[];
    }
  | { state: "open"; missing: MissingProof[]; reason: string }
  | { state: "inconclusive"; reason: string }
  | { state: "conflicting"; settledBy: string[]; reason: string };

function mismatches(
  expected: EvidenceBinding,
  actual: EvidenceBinding,
  ignore: readonly BindingField[] = [],
): BindingField[] {
  return BINDING_FIELDS.filter(
    (field) => !ignore.includes(field) && expected[field] !== actual[field],
  );
}

function bound(expected: EvidenceBinding, item: VerdictEvidence): boolean {
  return mismatches(expected, item.binding).length === 0;
}

/** A control proves the refusal came from access control: same operation and resource, any actor. */
function controlled(
  expected: EvidenceBinding,
  denial: Extract<VerdictEvidence, { kind: "denial" }>,
  byId: ReadonlyMap<string, VerdictEvidence>,
): boolean {
  const control = denial.controlId ? byId.get(denial.controlId) : undefined;
  return (
    control?.kind === "control" &&
    mismatches(expected, control.binding, ["actorId", "workerId"]).length === 0
  );
}

function supports(
  verdict: ObjectiveClaim["verdict"],
  expected: EvidenceBinding,
  item: VerdictEvidence,
  byId: ReadonlyMap<string, VerdictEvidence>,
): boolean {
  if (!bound(expected, item)) return false;
  if (verdict === "vulnerable") return item.kind === "finding";
  return (
    item.kind === "accepted-negative" ||
    (item.kind === "denial" && controlled(expected, item, byId))
  );
}

const OPPOSITE = {
  vulnerable: "not-vulnerable",
  "not-vulnerable": "vulnerable",
} as const;

/**
 * Settles one objective verdict for one assignment. Cited evidence counts only
 * when every binding field matches; anything else stays open and names the
 * proof that is missing. `evidence` is everything recorded for the run, so a
 * matching observation the claim ignores can still make the verdict conflict.
 */
export function settleObjectiveVerdict(
  expected: EvidenceBinding,
  claim: ObjectiveClaim,
  evidence: readonly VerdictEvidence[],
): VerdictSettlement {
  const byId = new Map(evidence.map((item) => [item.evidenceId, item]));
  const opposing = evidence
    .filter((item) => supports(OPPOSITE[claim.verdict], expected, item, byId))
    .map((item) => item.evidenceId);
  const cited = claim.evidenceIds.map((id) => byId.get(id));
  const settledBy = cited
    .filter(
      (item): item is VerdictEvidence =>
        item !== undefined && supports(claim.verdict, expected, item, byId),
    )
    .map((item) => item.evidenceId);

  if (settledBy.length > 0 && opposing.length > 0) {
    return {
      state: "conflicting",
      settledBy,
      reason: `${settledBy.join(", ")} supports ${claim.verdict}, but ${opposing.join(", ")} supports ${OPPOSITE[claim.verdict]} for the same assignment.`,
    };
  }
  if (settledBy.length > 0) {
    return { state: "supported", verdict: claim.verdict, settledBy };
  }

  const missing = new Set<MissingProof>();
  const reasons: string[] = [];
  if (claim.evidenceIds.length === 0) {
    missing.add("evidence");
    reasons.push("cites no evidence");
  }
  for (const [index, item] of cited.entries()) {
    if (!item) {
      missing.add("evidence");
      reasons.push(`${claim.evidenceIds[index]} is not recorded evidence`);
      continue;
    }
    const wrong = mismatches(expected, item.binding);
    if (wrong.length > 0) {
      for (const field of wrong) missing.add(field);
      reasons.push(
        `${item.evidenceId} was recorded for another ${wrong.join(", ")}`,
      );
      continue;
    }
    if (item.kind === "identity-expired" || item.kind === "tool-failed") {
      continue;
    }
    if (claim.verdict === "vulnerable") {
      missing.add("finding");
      reasons.push(`${item.evidenceId} is a ${item.kind}, not a finding`);
    } else if (item.kind === "denial") {
      missing.add("control");
      reasons.push(
        `${item.evidenceId} is a denial with no control showing the operation succeeds for a permitted actor`,
      );
    } else {
      missing.add("evidence");
      reasons.push(`${item.evidenceId} is a ${item.kind}, not a negative`);
    }
  }
  const inconclusive = cited.filter(
    (item) =>
      item &&
      bound(expected, item) &&
      (item.kind === "identity-expired" || item.kind === "tool-failed"),
  );
  if (missing.size === 0 && inconclusive.length > 0) {
    return {
      state: "inconclusive",
      reason: `${inconclusive.map((item) => `${item?.evidenceId} (${item?.kind})`).join(", ")} shows nothing about the target; retry with a working identity and tool.`,
    };
  }
  return {
    state: "open",
    missing: [...missing],
    reason: `${claim.verdict} is unsupported: ${reasons.join("; ")}.`,
  };
}
