import {
  type Check,
  type CheckEvent,
  type CheckResult,
  deriveCheckId,
  reduceCheck,
} from "../checks";
import type { AgentManifestEntry } from "../session/persistence";

export interface SwarmCheck {
  checkId: string;
  workerId: string;
  target: string;
  objective: string;
  verdict: Extract<CheckResult, { state: "known" }>["verdict"];
  tested: boolean;
}

export interface SwarmCoverage {
  complete: boolean;
  checks: SwarmCheck[];
}

// Native swarm workers have no actor or application revision identity yet.
const UNSCOPED = "unscoped";

/**
 * Derive one shared-lifecycle check per swarm worker. A worker that failed or
 * never finished leaves its check untested, so the run is incomplete even when
 * no finding was recorded.
 */
export function swarmCoverage(
  scope: string,
  entries: readonly AgentManifestEntry[],
): SwarmCoverage {
  const checks = entries.map((entry): SwarmCheck => {
    const objective = entry.objective || entry.vulnerabilityClass;
    const assignment = {
      targetId: scope,
      resourceId: entry.target,
      operationId: "pentest",
      actorId: UNSCOPED,
      revision: UNSCOPED,
      preconditions: [],
      objectiveId: objective,
    };
    const checkId = deriveCheckId(assignment);
    const check: Check = { version: 1, checkId, assignment };
    const result = reduceCheck(check, workerEvents(checkId, entry));
    if (result.state === "unknown") {
      return {
        checkId,
        workerId: entry.id,
        target: entry.target,
        objective,
        verdict: "unresolved",
        tested: false,
      };
    }
    return {
      checkId,
      workerId: entry.id,
      target: entry.target,
      objective,
      verdict: result.verdict,
      tested:
        result.verdict !== "blocked" &&
        result.attempts.some((attempt) => attempt.state === "finished"),
    };
  });
  return { complete: checks.every((check) => check.tested), checks };
}

function workerEvents(
  checkId: string,
  entry: AgentManifestEntry,
): CheckEvent[] {
  const attempt = { version: 1, checkId, attemptId: entry.id } as const;
  const events: CheckEvent[] = [
    {
      ...attempt,
      eventId: `${entry.id}:started`,
      kind: "attempt",
      state: "started",
    },
  ];
  if (entry.status === "completed") {
    events.push({
      ...attempt,
      eventId: `${entry.id}:finished`,
      kind: "attempt",
      state: "finished",
    });
  } else if (entry.status === "failed") {
    events.push({
      ...attempt,
      eventId: `${entry.id}:blocked`,
      kind: "decision",
      verdict: "blocked",
    });
  }
  return events;
}
