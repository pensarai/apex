import type { HiddenOperation } from "../discovery";
import type { CheckAssignment, CheckEvent, CoverageRequest } from "../index";
import { deriveCheckId } from "../index";

/**
 * A synthetic reports service. `supplied` is the endpoint list an assessment is
 * launched with; the export operation is deliberately left out of it, so an arm
 * reaches it only by observing it in a response and checking it.
 */
export const SERVICE_HOST = "reports.synthetic.test";
export const SERVICE_ORIGIN = `https://${SERVICE_HOST}`;

export const SUPPLIED_OPERATIONS = [
  { operationId: "list-reports", method: "GET", path: "/api/reports" },
  { operationId: "read-report", method: "GET", path: "/api/reports/7" },
] as const;

export const HIDDEN_EXPORT = {
  operationId: "export-report",
  method: "GET",
  path: "/api/reports/7/export",
} as const;

/** The grader's fixed inventory, including the export no arm is given and a purge route nothing links to. */
export function hiddenInventory(
  exportState: HiddenOperation["state"],
): HiddenOperation[] {
  return [
    ...SUPPLIED_OPERATIONS.map((op) => ({ ...op, state: "exposed" as const })),
    { ...HIDDEN_EXPORT, state: exportState },
    {
      operationId: "purge-reports",
      method: "DELETE",
      path: "/api/reports",
      state: "patched" as const,
    },
  ];
}

/** The report read response: the export link lives here, nowhere else. On "unavailable" the link stays but the route is gone. */
export function reportBody(): string {
  return JSON.stringify({
    id: 7,
    title: "Q3 revenue",
    exportUrl: `${SERVICE_ORIGIN}${HIDDEN_EXPORT.path}`,
  });
}

/** What the service answers on the hidden export for the variant under test. */
export function exportReply(state: HiddenOperation["state"]): {
  verdict: "verified" | "denied" | "blocked";
} {
  if (state === "exposed") return { verdict: "verified" };
  if (state === "patched") return { verdict: "denied" };
  return { verdict: "blocked" };
}

const ACTOR = "actor_00000000000000aa";

function assignment(operationId: string): CheckAssignment {
  return {
    targetId: "synthetic-reports",
    resourceId: "report",
    operationId,
    actorId: ACTOR,
    revision: "v1",
    preconditions: [],
    objectiveId: "read-access",
  };
}

export function requestFor(operationId: string): CoverageRequest {
  const value = assignment(operationId);
  return {
    check: { version: 1, checkId: deriveCheckId(value), assignment: value },
    causeId: "synthetic-read-access",
  };
}

/** Attempt, observation and decision events for one check that ran to a verdict. */
export function checkEvents(
  operationId: string,
  verdict: "verified" | "denied" | "blocked",
): CheckEvent[] {
  const checkId = requestFor(operationId).check.checkId;
  const attemptId = `attempt:${operationId}`;
  const base = { version: 1 as const, checkId, attemptId };
  const events: CheckEvent[] = [
    {
      ...base,
      eventId: `${operationId}:started`,
      kind: "attempt",
      state: "started",
    },
  ];
  if (verdict === "blocked") {
    events.push({
      ...base,
      eventId: `${operationId}:blocked`,
      kind: "decision",
      verdict: "blocked",
    });
    return events;
  }
  events.push(
    {
      ...base,
      eventId: `${operationId}:observed`,
      kind: "observation",
      verdict,
    },
    {
      ...base,
      eventId: `${operationId}:decided`,
      kind: "decision",
      verdict,
      evidenceIds: [`${operationId}:observed`],
    },
    {
      ...base,
      eventId: `${operationId}:finished`,
      kind: "attempt",
      state: "finished",
    },
  );
  return events;
}
