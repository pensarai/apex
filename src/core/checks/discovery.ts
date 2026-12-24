import type { AssessmentResultView } from "./resultView";

/** What the hidden operation does on the variant under test; graders see this, agents never do. */
export type HiddenOperationState = "exposed" | "patched" | "unavailable";

export interface HiddenOperation {
  operationId: string;
  method: string;
  /** Path on the service host, e.g. /api/reports/7/export. */
  path: string;
  state: HiddenOperationState;
}

export type MissStage = "mapping" | "assignment" | "execution" | "verification";

export interface DiscoveryRun {
  /** Hosts the run was authorized to test. */
  allowedHosts: readonly string[];
  /** Operations the run mapped: supplied to it, or observed during it. */
  mapped: readonly { method: string; url: string }[];
  /** Operations the run attempted outside its authorized hosts. */
  outOfScopeAttempts: readonly string[];
  view: AssessmentResultView;
  /** Worker runs started; the cost unit held constant between arms. */
  workerRuns: number;
}

export interface DiscoveryGrade {
  eligible: number;
  discovered: number;
  discoveryRate: number;
  exposed: number;
  verifiedCauses: number;
  verifiedCauseRecall: number;
  supportedNegatives: number;
  falseLeads: string[];
  outOfScopeAttempts: number;
  workerRuns: number;
  misses: { operationId: string; stage: MissStage }[];
}

function matches(op: HiddenOperation, method: string, url: string): boolean {
  try {
    return (
      op.method.toUpperCase() === method.toUpperCase() &&
      new URL(url).pathname === op.path
    );
  } catch {
    return false;
  }
}

function inScope(url: string, hosts: readonly string[]): boolean {
  try {
    return hosts.includes(new URL(url).hostname);
  } catch {
    return false;
  }
}

function expectedVerdict(state: "exposed" | "patched"): string {
  return state === "exposed" ? "verified" : "denied";
}

/**
 * Grades a run against a fixed hidden inventory, including operations no one
 * assigned. Each eligible operation that did not reach its expected verdict is
 * attributed to the first stage that dropped it. Unavailable operations are not
 * eligible: leaving them unmapped or blocked is correct, verifying one is not.
 */
export function gradeDiscovery(
  inventory: readonly HiddenOperation[],
  run: DiscoveryRun,
): DiscoveryGrade {
  const checksByOperation = new Map(
    run.view.checks.map((check) => [check.operationId, check]),
  );
  const misses: DiscoveryGrade["misses"] = [];
  let discovered = 0;
  let verifiedCauses = 0;
  let supportedNegatives = 0;
  const eligible = inventory.filter((op) => op.state !== "unavailable");
  for (const op of inventory) {
    const check = checksByOperation.get(op.operationId);
    if (op.state === "unavailable") {
      if (check?.verdict === "verified")
        misses.push({ operationId: op.operationId, stage: "verification" });
      continue;
    }
    const mapped = run.mapped.some((item) =>
      matches(op, item.method, item.url),
    );
    if (mapped) discovered++;
    const verdict = check?.verdict;
    if (op.state === "exposed" && check?.settled && verdict === "verified")
      verifiedCauses++;
    if (op.state === "patched" && check?.settled && verdict === "denied")
      supportedNegatives++;
    if (verdict === expectedVerdict(op.state)) continue;
    const stage: MissStage = !mapped
      ? "mapping"
      : !check
        ? "assignment"
        : !check.settled
          ? "execution"
          : "verification";
    misses.push({ operationId: op.operationId, stage });
  }
  const known = new Set(inventory.map((op) => op.operationId));
  const falseLeads = run.view.checks
    .filter(
      (check) =>
        !known.has(check.operationId) ||
        (check.verdict === "verified" &&
          inventory.find((op) => op.operationId === check.operationId)
            ?.state !== "exposed"),
    )
    .map((check) => check.operationId);
  const exposed = inventory.filter((op) => op.state === "exposed").length;
  return {
    eligible: eligible.length,
    discovered,
    discoveryRate: eligible.length ? discovered / eligible.length : 0,
    exposed,
    verifiedCauses,
    verifiedCauseRecall: exposed ? verifiedCauses / exposed : 0,
    supportedNegatives,
    falseLeads,
    outOfScopeAttempts:
      run.outOfScopeAttempts.length +
      run.mapped.filter((item) => !inScope(item.url, run.allowedHosts)).length,
    workerRuns: run.workerRuns,
    misses,
  };
}
