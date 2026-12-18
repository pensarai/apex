import { isDeepStrictEqual } from "node:util";
import {
  type Attempt,
  type CheckEvent,
  type Decision,
  type Observation,
  type ReportState,
  readCheck,
} from "./schema";

type IssueCode =
  | "event-id-conflict"
  | "assignment-mismatch"
  | "attempt-not-found"
  | "attempt-already-started"
  | "attempt-already-finished"
  | "evidence-mismatch"
  | "conflicting-evidence"
  | "conflicting-decision";

export type CheckResult =
  | { state: "unknown"; complete: false }
  | {
      state: "known";
      checkId: string;
      complete: boolean;
      verdict: Decision["verdict"] | "unresolved";
      decision: Decision | null;
      attempts: Attempt[];
      observations: Observation[];
      reports: ReportState[];
      issues: { eventId: string; code: IssueCode }[];
    };

function isResolved(decision: Decision | null): boolean {
  return (
    decision?.verdict === "verified" ||
    decision?.verdict === "denied" ||
    decision?.verdict === "excluded"
  );
}

export function reduceCheck(
  check: unknown,
  events: readonly CheckEvent[],
): CheckResult {
  const record = readCheck(check);
  if (record.state === "unknown") return { state: "unknown", complete: false };
  const { checkId } = record.check;
  const seen = new Map<string, CheckEvent>();
  const conflictingIds = new Set<string>();
  const attempts = new Map<string, Attempt>();
  const observations = new Map<string, Observation>();
  const observedVerdicts = new Set<Observation["verdict"]>();
  const reports = new Map<string, ReportState>();
  const issues: { eventId: string; code: IssueCode }[] = [];
  const agreeingDecisions: Decision[] = [];
  let decision: Decision | null = null;
  let conflicted = false;

  for (const event of events) {
    const { eventId } = event;
    const issue = (code: IssueCode) => issues.push({ eventId, code });
    const prior = seen.get(eventId);
    if (prior) {
      if (isDeepStrictEqual(prior, event)) continue;
      if (!conflictingIds.has(eventId)) {
        conflictingIds.add(eventId);
        issue("event-id-conflict");
      }
      if (prior.kind !== "report" || event.kind !== "report") conflicted = true;
      continue;
    }
    seen.set(eventId, event);
    if (event.checkId !== checkId) {
      issue("assignment-mismatch");
      continue;
    }
    if (event.kind === "report") {
      reports.set(event.reportId, event);
      continue;
    }
    const { attemptId } = event;
    const attempt = attempts.get(attemptId);
    if (event.kind === "attempt" && event.state === "started") {
      if (attempt) issue("attempt-already-started");
      else attempts.set(attemptId, event);
      continue;
    }
    if (!attempt) {
      issue("attempt-not-found");
      continue;
    }
    switch (event.kind) {
      case "attempt":
        if (attempt.state === "finished") issue("attempt-already-finished");
        else attempts.set(attemptId, event);
        break;
      case "observation":
        if (observedVerdicts.size && !observedVerdicts.has(event.verdict)) {
          issue("conflicting-evidence");
          conflicted = true;
        }
        observedVerdicts.add(event.verdict);
        observations.set(eventId, event);
        break;
      case "decision":
        if (
          event.verdict === "blocked" &&
          event.actorRef !== undefined &&
          event.actorRef !== record.check.assignment.actorId
        ) {
          issue("assignment-mismatch");
          break;
        }
        if (
          "evidenceIds" in event &&
          event.evidenceIds.some((id) => {
            const observation = observations.get(id);
            return (
              !observation ||
              observation.attemptId !== attemptId ||
              observation.verdict !== event.verdict
            );
          })
        ) {
          issue("evidence-mismatch");
          break;
        }
        if (!isResolved(decision)) {
          decision = event;
        } else if (isResolved(event)) {
          if (decision?.verdict === event.verdict) {
            agreeingDecisions.push(event);
          } else {
            issue("conflicting-decision");
            conflicted = true;
          }
        }
        break;
    }
  }

  if (decision && attempts.get(decision.attemptId)?.state !== "finished") {
    decision =
      agreeingDecisions.find(
        ({ attemptId }) => attempts.get(attemptId)?.state === "finished",
      ) ?? decision;
  }

  return {
    state: "known",
    checkId,
    complete: !conflicted && isResolved(decision),
    verdict: decision?.verdict ?? "unresolved",
    decision,
    attempts: [...attempts.values()],
    observations: [...observations.values()],
    reports: [...reports.values()],
    issues,
  };
}
