import {
  type AssessmentResultView,
  buildAssessmentResultView,
  type CheckEvent,
  type CheckResult,
  type CoverageRequest,
  type ReportDeliveryState,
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

export interface SwarmCheckVerdict {
  checkId: string;
  verdict: "verified" | "denied";
  evidenceId?: string;
  causeId?: string;
}

export interface SwarmFindingRef {
  checkId?: string;
  causeId?: string;
  id?: string;
  title?: string;
}

export function buildSwarmAssessmentResult(
  entries: readonly AgentManifestEntry[],
  options: {
    snapshotId: string;
    revision: string;
    reportDelivery?: { state: ReportDeliveryState; reportId?: string | null };
    findings?: readonly SwarmFindingRef[];
    verdicts?: readonly SwarmCheckVerdict[];
    events?: readonly CheckEvent[];
  },
): AssessmentResultView {
  const requested: CoverageRequest[] = [];
  const events: CheckEvent[] = [];
  const seenCheckIds = new Set<string>();
  const knownEntries: Array<{
    check: Extract<ReturnType<typeof readCheck>, { state: "known" }>["check"];
    entry: AgentManifestEntry;
  }> = [];
  for (const entry of entries) {
    const stored = readCheck(entry.check);
    if (stored.state !== "known") continue;
    knownEntries.push({ check: stored.check, entry });
  }
  const revision =
    knownEntries[knownEntries.length - 1]?.check.assignment.revision ??
    options.revision;
  const verdictsByCheck = new Map<string, SwarmCheckVerdict>();
  for (const finding of options.findings ?? []) {
    if (!finding.checkId) continue;
    verdictsByCheck.set(finding.checkId, {
      checkId: finding.checkId,
      verdict: "verified",
      evidenceId: finding.id ?? finding.title,
      causeId: finding.causeId ?? finding.id ?? finding.title,
    });
  }
  for (const verdict of options.verdicts ?? []) {
    verdictsByCheck.set(verdict.checkId, verdict);
  }
  const priorRevisions = new Set<string>();
  const historicalCheckIds: string[] = [];
  for (const { check, entry } of knownEntries) {
    if (check.assignment.revision !== revision) {
      priorRevisions.add(check.assignment.revision);
      historicalCheckIds.push(check.checkId);
      continue;
    }
    const recordedVerdict = verdictsByCheck.get(check.checkId);
    if (!seenCheckIds.has(check.checkId)) {
      seenCheckIds.add(check.checkId);
      requested.push({
        check,
        ...(recordedVerdict?.causeId
          ? { causeId: recordedVerdict.causeId }
          : {}),
      });
    }
    events.push(...workerEvents(check.checkId, entry, recordedVerdict));
  }
  for (const event of options.events ?? []) {
    if (seenCheckIds.has(event.checkId)) {
      events.push(event);
    }
  }
  return buildAssessmentResultView({
    snapshotId: options.snapshotId,
    revision,
    requested,
    events,
    reportDelivery: options.reportDelivery,
    historicalCoverage: {
      priorRevisions: [...priorRevisions],
      settledCheckIds: historicalCheckIds,
    },
  });
}

function workerEvents(
  checkId: string,
  entry: AgentManifestEntry,
  recordedVerdict?: SwarmCheckVerdict,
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
  if (recordedVerdict) {
    const observationId =
      recordedVerdict.evidenceId ??
      `${entry.id}:obs:${recordedVerdict.verdict}`;
    events.push(
      {
        ...attempt,
        eventId: observationId,
        kind: "observation",
        verdict: recordedVerdict.verdict,
      },
      {
        ...attempt,
        eventId: `${entry.id}:decision:${recordedVerdict.verdict}`,
        kind: "decision",
        verdict: recordedVerdict.verdict,
        evidenceIds: [observationId],
      },
    );
  }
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
