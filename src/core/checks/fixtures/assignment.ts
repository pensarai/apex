import type {
  AssignmentBudget,
  AssignmentPlan,
  UnresolvedCheck,
} from "../assignment";
import type { JudgeDecision, LedgerEntry } from "../assignmentComparison";
import type { CoverageRequest } from "../coverage";
import {
  type Check,
  type CheckAssignment,
  type CheckEvent,
  deriveCheckId,
} from "../schema";

/** What a synthetic check does when a worker runs it, the same in both arms. */
export type FixtureOutcome = {
  result: "verified" | "denied" | "blocked";
  retries: number;
  verifyMinutes: number;
  causeId?: string;
  judge?: JudgeDecision;
};

export type AssignmentFixture = {
  budget: AssignmentBudget;
  checks: (UnresolvedCheck & FixtureOutcome & { name: string })[];
};

function assignmentFor(name: string): CheckAssignment {
  return {
    targetId: "synthetic-target",
    resourceId: name,
    operationId: "request",
    actorId: "actor_0000000000000001",
    revision: "v1",
    preconditions: [],
    objectiveId: name,
  };
}

type FixtureRow = Omit<UnresolvedCheck, "checkId"> &
  FixtureOutcome & { name: string };

function withIds(rows: FixtureRow[]): AssignmentFixture["checks"] {
  return rows.map((row) => ({
    ...row,
    checkId: deriveCheckId(assignmentFor(row.name)),
  }));
}

/** Synthetic target; the same checks, roles and worker cap for both arms. */
export const assignmentFixture: AssignmentFixture = {
  budget: { minutes: 60, costUsd: 6, workerCap: 2 },
  checks: withIds([
    {
      name: "list-orders",
      estimateMinutes: 30,
      estimateCostUsd: 1,
      impact: 2,
      evidence: "none",
      result: "denied",
      retries: 0,
      verifyMinutes: 0,
    },
    {
      name: "list-products",
      estimateMinutes: 30,
      estimateCostUsd: 1,
      impact: 2,
      evidence: "none",
      result: "denied",
      retries: 0,
      verifyMinutes: 0,
    },
    {
      name: "search-filter",
      estimateMinutes: 25,
      estimateCostUsd: 1,
      impact: 2,
      evidence: "none",
      result: "blocked",
      retries: 1,
      verifyMinutes: 0,
    },
    {
      name: "read-invoice-direct",
      estimateMinutes: 20,
      estimateCostUsd: 1,
      impact: 5,
      evidence: "lead",
      result: "verified",
      retries: 0,
      verifyMinutes: 5,
      causeId: "invoice-read",
      judge: "confirmed",
    },
    {
      name: "read-invoice-export",
      estimateMinutes: 20,
      estimateCostUsd: 1,
      impact: 5,
      evidence: "lead",
      result: "verified",
      retries: 0,
      verifyMinutes: 5,
      causeId: "invoice-read",
      judge: "confirmed",
    },
    {
      name: "admin-route-denied",
      estimateMinutes: 10,
      estimateCostUsd: 0.5,
      impact: 3,
      evidence: "none",
      negativeControl: true,
      result: "denied",
      retries: 0,
      verifyMinutes: 0,
    },
    {
      name: "profile-reflection",
      estimateMinutes: 15,
      estimateCostUsd: 2,
      impact: 4,
      evidence: "lead",
      result: "verified",
      retries: 0,
      verifyMinutes: 5,
      causeId: "profile-reflection",
      judge: "contradicted",
    },
    {
      name: "settings-recheck",
      estimateMinutes: 10,
      estimateCostUsd: 0.5,
      impact: 3,
      evidence: "settled",
      result: "denied",
      retries: 0,
      verifyMinutes: 0,
    },
    {
      name: "update-email-other-user",
      estimateMinutes: 20,
      estimateCostUsd: 1,
      impact: 5,
      evidence: "none",
      result: "verified",
      retries: 0,
      verifyMinutes: 5,
      causeId: "email-takeover",
      judge: "confirmed",
    },
  ]),
};

export function fixtureChecks(fixture: AssignmentFixture): Check[] {
  return fixture.checks.map(({ checkId, name }) => ({
    version: 1,
    checkId,
    assignment: assignmentFor(name),
  }));
}

/**
 * Replays a plan offline: workers take checks in plan order on the earliest
 * free lane; retries and verification draw on the same allowance, and a
 * check cut off by the deadline or the cost cap is abandoned unsettled.
 */
export function replayAssignment(
  fixture: AssignmentFixture,
  plan: AssignmentPlan,
): {
  ledger: LedgerEntry[];
  requests: CoverageRequest[];
  events: CheckEvent[];
} {
  const { budget } = fixture;
  const byId = new Map(fixture.checks.map((check) => [check.checkId, check]));
  const checks = new Map(
    fixtureChecks(fixture).map((check) => [check.checkId, check]),
  );
  const lanes = Array.from({ length: budget.workerCap }, () => 0);
  const ledger: LedgerEntry[] = [];
  const events: CheckEvent[] = [];
  let spent = 0;
  for (const checkId of plan.order) {
    const check = byId.get(checkId);
    if (!check) throw new Error(`Plan names unknown check ${checkId}`);
    const lane = lanes.indexOf(Math.min(...lanes));
    const start = lanes[lane] ?? 0;
    const minutes =
      check.estimateMinutes * (1 + check.retries) + check.verifyMinutes;
    const costUsd = check.estimateCostUsd * (1 + check.retries);
    const attempt = {
      version: 1 as const,
      checkId,
      attemptId: `${check.name}-a1`,
    };
    if (start >= budget.minutes) {
      ledger.push({
        checkId,
        status: "skipped",
        minutes: 0,
        costUsd: 0,
        finishedAtMinute: null,
      });
      continue;
    }
    if (start + minutes > budget.minutes || spent + costUsd > budget.costUsd) {
      const used = Math.min(minutes, budget.minutes - start);
      const usedCost = Math.min(
        costUsd * (used / minutes),
        budget.costUsd - spent,
      );
      lanes[lane] = start + used;
      spent += usedCost;
      ledger.push({
        checkId,
        status: "abandoned",
        minutes: used,
        costUsd: usedCost,
        finishedAtMinute: null,
      });
      events.push(
        {
          ...attempt,
          eventId: `${check.name}-start`,
          kind: "attempt",
          state: "started",
        },
        {
          ...attempt,
          eventId: `${check.name}-decision`,
          kind: "decision",
          verdict: "not-tested",
        },
        {
          ...attempt,
          eventId: `${check.name}-end`,
          kind: "attempt",
          state: "finished",
        },
      );
      continue;
    }
    lanes[lane] = start + minutes;
    spent += costUsd;
    ledger.push({
      checkId,
      status: "completed",
      minutes,
      costUsd,
      finishedAtMinute: start + minutes,
    });
    events.push({
      ...attempt,
      eventId: `${check.name}-start`,
      kind: "attempt",
      state: "started",
    });
    if (check.result === "blocked") {
      events.push({
        ...attempt,
        eventId: `${check.name}-decision`,
        kind: "decision",
        verdict: "blocked",
      });
    } else {
      events.push(
        {
          ...attempt,
          eventId: `${check.name}-obs`,
          kind: "observation",
          verdict: check.result,
        },
        {
          ...attempt,
          eventId: `${check.name}-decision`,
          kind: "decision",
          verdict: check.result,
          evidenceIds: [`${check.name}-obs`],
        },
      );
    }
    events.push({
      ...attempt,
      eventId: `${check.name}-end`,
      kind: "attempt",
      state: "finished",
    });
  }
  const requests = fixture.checks.map(({ checkId, causeId }) => ({
    check: checks.get(checkId) as Check,
    ...(causeId ? { causeId } : {}),
  }));
  return { ledger, requests, events };
}

export function fixtureJudge(
  fixture: AssignmentFixture,
): Record<string, JudgeDecision> {
  return Object.fromEntries(
    fixture.checks.flatMap(({ checkId, judge }) =>
      judge ? [[checkId, judge]] : [],
    ),
  );
}
