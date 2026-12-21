import { reduceCheck } from "./reduce";
import { type Check, type CheckEvent, readCheck } from "./schema";

export type CoverageRequest = {
  check: Check;
  exclusion?: string;
  causeId?: string;
};

export function summarizeCheckCoverage({
  requested,
  events,
  noChange = false,
  includeEvidenceIds = false,
}: {
  requested: readonly CoverageRequest[];
  events: readonly CheckEvent[];
  noChange?: boolean;
  includeEvidenceIds?: boolean;
}) {
  if (noChange && (requested.length || events.length)) {
    throw new Error("No-change coverage cannot include check work");
  }

  const requests = new Map<string, CoverageRequest>();
  for (const request of requested) {
    const record = readCheck(request.check);
    if (record.state === "unknown" || requests.has(record.check.checkId)) {
      throw new Error("Invalid or duplicate requested check");
    }
    requests.set(record.check.checkId, request);
  }

  const byCheck = new Map<string, CheckEvent[]>();
  for (const event of events) {
    if (!requests.has(event.checkId)) {
      throw new Error("Coverage event does not belong to a requested check");
    }
    const group = byCheck.get(event.checkId) ?? [];
    group.push(event);
    byCheck.set(event.checkId, group);
  }

  const findings = new Map<string, string[]>();
  const byId = (
    [a]: readonly [string, unknown],
    [b]: readonly [string, unknown],
  ) => (a < b ? -1 : a > b ? 1 : 0);
  const checks = [...requests]
    .sort(byId)
    .map(([checkId, { check, exclusion, causeId }]) => {
      const checkEvents = byCheck.get(checkId) ?? [];
      const result = reduceCheck(check, checkEvents);
      if (result.state !== "known") throw new Error("Invalid requested check");
      const { decision } = result;
      const policyReason =
        exclusion ??
        (result.complete && decision?.verdict === "excluded"
          ? decision.policyReason
          : null);
      if (exclusion !== undefined && result.attempts.length > 0) {
        throw new Error("A check excluded from scope cannot have attempts");
      }
      const settled =
        policyReason === null &&
        result.complete &&
        result.attempts.some(
          ({ attemptId, state }) =>
            attemptId === decision?.attemptId && state === "finished",
        );
      if (settled && decision?.verdict === "verified") {
        const id = causeId ?? checkId;
        const support = findings.get(id) ?? [];
        support.push(checkId);
        findings.set(id, support);
      }
      return {
        checkId,
        operationId: check.assignment.operationId,
        exclusion: policyReason,
        attempted: result.attempts.length > 0,
        settled,
        verdict: policyReason === null ? result.verdict : "excluded",
        observations: result.observations.map(({ verdict }) => verdict).sort(),
        ...(includeEvidenceIds &&
        settled &&
        decision &&
        "evidenceIds" in decision
          ? { evidenceIds: [...new Set(decision.evidenceIds)].sort() }
          : {}),
        issues: result.issues.map(({ code }) => code).sort(),
        blocker:
          decision?.verdict === "blocked" ? (decision.reason ?? null) : null,
      };
    });

  const ids = (predicate: (check: (typeof checks)[number]) => boolean) =>
    checks.filter(predicate).map(({ checkId }) => checkId);
  const settled = ids((check) => check.settled);
  const remaining = ids((check) => check.exclusion === null && !check.settled);

  return {
    status: noChange
      ? ("no-change" as const)
      : settled.length > 0 && remaining.length === 0
        ? ("fully-tested" as const)
        : ("incomplete" as const),
    requested: checks.map(({ checkId }) => checkId),
    excluded: ids((check) => check.exclusion !== null),
    attempted: ids((check) => check.attempted),
    settled,
    remaining,
    findings: [...findings].sort(byId).map(([causeId, checkIds]) => ({
      causeId,
      checkIds,
    })),
    checks,
  };
}
