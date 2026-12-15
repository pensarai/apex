import {
  type CheckEvent,
  type CheckResult,
  readCheck,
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

/**
 * Reduce each swarm worker's stored check through the shared lifecycle. A
 * worker that failed or never finished leaves its check untested, so the run is
 * incomplete even when no finding was recorded. A worker without a valid stored
 * check is untested too.
 */
export function swarmCoverage(
  entries: readonly AgentManifestEntry[],
): SwarmCoverage {
  const checks = entries.map((entry): SwarmCheck => {
    const stored = readCheck(entry.check);
    const base = {
      workerId: entry.id,
      target: entry.target,
      objective: entry.objective || entry.vulnerabilityClass,
    };
    const result =
      stored.state === "known"
        ? reduceCheck(stored.check, workerEvents(stored.check.checkId, entry))
        : stored;
    if (stored.state === "unknown" || result.state === "unknown") {
      return {
        ...base,
        checkId: entry.checkId ?? "",
        verdict: "unresolved",
        tested: false,
      };
    }
    return {
      ...base,
      checkId: stored.check.checkId,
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
