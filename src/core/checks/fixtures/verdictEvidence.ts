import type {
  EvidenceBinding,
  MissingProof,
  ObjectiveClaim,
  VerdictEvidence,
  VerdictSettlement,
} from "../index";

/** Synthetic assignment shared by every contract case. */
export const contractAssignment: EvidenceBinding = {
  assignmentId: "assign-orders-0",
  workerId: "worker-a",
  targetId: "target-orders",
  resourceId: "https://app.example.test/api/orders",
  actorId: "actor_aaaaaaaaaaaaaaaa",
  revision: "rev-1",
  objectiveId: "objective-0",
  operationId: "read-order",
};

const at = (
  evidenceId: string,
  kind: VerdictEvidence["kind"],
  binding: Partial<EvidenceBinding> = {},
  extra: { controlId?: string } = {},
) =>
  ({
    evidenceId,
    kind,
    binding: { ...contractAssignment, ...binding },
    ...extra,
  }) as VerdictEvidence;

type Expected =
  | { state: "supported"; settledBy: string[] }
  | { state: "open"; missing: MissingProof[] }
  | { state: "inconclusive" | "conflicting" };

export interface VerdictContractCase {
  name: string;
  claim: ObjectiveClaim;
  evidence: VerdictEvidence[];
  expected: Expected;
}

const vulnerable = (...evidenceIds: string[]): ObjectiveClaim => ({
  verdict: "vulnerable",
  evidenceIds,
});
const negative = (...evidenceIds: string[]): ObjectiveClaim => ({
  verdict: "not-vulnerable",
  evidenceIds,
});
const permitted = { actorId: "actor_bbbbbbbbbbbbbbbb", workerId: "worker-b" };

/**
 * Cases every verdict path must agree on. A host maps each case into its own
 * result shape, runs its validator, and compares with
 * {@link matchesVerdictContract}.
 */
export const verdictContractCases: readonly VerdictContractCase[] = [
  {
    name: "finding for the assigned check",
    claim: vulnerable("f-1"),
    evidence: [at("f-1", "finding")],
    expected: { state: "supported", settledBy: ["f-1"] },
  },
  {
    name: "finding from a neighboring worker",
    claim: vulnerable("f-1"),
    evidence: [at("f-1", "finding", { workerId: "worker-z" })],
    expected: { state: "open", missing: ["workerId"] },
  },
  {
    name: "finding on another target",
    claim: vulnerable("f-1"),
    evidence: [
      at("f-1", "finding", {
        targetId: "target-billing",
        resourceId: "https://app.example.test/api/billing",
      }),
    ],
    expected: { state: "open", missing: ["targetId", "resourceId"] },
  },
  {
    name: "finding for another objective index",
    claim: vulnerable("f-1"),
    evidence: [
      at("f-1", "finding", {
        assignmentId: "assign-orders-1",
        objectiveId: "objective-1",
      }),
    ],
    expected: { state: "open", missing: ["assignmentId", "objectiveId"] },
  },
  {
    name: "finding as another actor",
    claim: vulnerable("f-1"),
    evidence: [at("f-1", "finding", { actorId: permitted.actorId })],
    expected: { state: "open", missing: ["actorId"] },
  },
  {
    name: "finding at a stale revision",
    claim: vulnerable("f-1"),
    evidence: [at("f-1", "finding", { revision: "rev-0" })],
    expected: { state: "open", missing: ["revision"] },
  },
  {
    name: "finding for another operation",
    claim: vulnerable("f-1"),
    evidence: [at("f-1", "finding", { operationId: "delete-order" })],
    expected: { state: "open", missing: ["operationId"] },
  },
  {
    name: "uncited or unknown evidence",
    claim: vulnerable("f-404"),
    evidence: [],
    expected: { state: "open", missing: ["evidence"] },
  },
  {
    name: "vulnerable resting on a denial",
    claim: vulnerable("d-1"),
    evidence: [at("d-1", "denial")],
    expected: { state: "open", missing: ["finding"] },
  },
  {
    name: "controlled denial for the operation",
    claim: negative("d-1"),
    evidence: [
      at("d-1", "denial", {}, { controlId: "c-1" }),
      at("c-1", "control", permitted),
    ],
    expected: { state: "supported", settledBy: ["d-1"] },
  },
  {
    name: "denial alone",
    claim: negative("d-1"),
    evidence: [at("d-1", "denial")],
    expected: { state: "open", missing: ["control"] },
  },
  {
    name: "denial controlled on another operation",
    claim: negative("d-1"),
    evidence: [
      at("d-1", "denial", {}, { controlId: "c-1" }),
      at("c-1", "control", { ...permitted, operationId: "list-orders" }),
    ],
    expected: { state: "open", missing: ["control"] },
  },
  {
    name: "accepted requests showing no weakness",
    claim: negative("n-1"),
    evidence: [at("n-1", "accepted-negative")],
    expected: { state: "supported", settledBy: ["n-1"] },
  },
  {
    name: "expired identity",
    claim: negative("e-1"),
    evidence: [at("e-1", "identity-expired")],
    expected: { state: "inconclusive" },
  },
  {
    name: "failed tool",
    claim: negative("t-1"),
    evidence: [at("t-1", "tool-failed")],
    expected: { state: "inconclusive" },
  },
  {
    name: "negative contradicted by a finding for the same check",
    claim: negative("n-1"),
    evidence: [at("n-1", "accepted-negative"), at("f-1", "finding")],
    expected: { state: "conflicting" },
  },
];

export function matchesVerdictContract(
  actual: VerdictSettlement,
  expected: Expected,
): boolean {
  if (actual.state !== expected.state) return false;
  if (actual.state === "supported" && expected.state === "supported")
    return (
      JSON.stringify(actual.settledBy) === JSON.stringify(expected.settledBy)
    );
  if (actual.state === "open" && expected.state === "open")
    return (
      JSON.stringify([...actual.missing].sort()) ===
      JSON.stringify([...expected.missing].sort())
    );
  return "reason" in actual && actual.reason.length > 0;
}
