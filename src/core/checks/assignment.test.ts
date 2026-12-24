import { describe, expect, it } from "vitest";
import { planCheckAssignment } from "./assignment";
import {
  type ArmRun,
  compareAssignmentArms,
  gradeCheckEvents,
} from "./assignmentComparison";
import {
  assignmentFixture,
  fixtureChecks,
  fixtureJudge,
  replayAssignment,
} from "./fixtures/assignment";
import { buildAssessmentResultView } from "./resultView";

function runArm(policy: "fixed" | "adaptive"): ArmRun {
  const plan = planCheckAssignment(
    policy,
    assignmentFixture.checks,
    assignmentFixture.budget,
  );
  const { ledger, requests, events } = replayAssignment(
    assignmentFixture,
    plan,
  );
  const view = buildAssessmentResultView({
    snapshotId: `synthetic-${policy}`,
    revision: "v1",
    requested: requests,
    events,
  });
  const grades = gradeCheckEvents(
    fixtureChecks(assignmentFixture),
    events,
    fixtureJudge(assignmentFixture),
  );
  return { plan, ledger, view, grades };
}

const idOf = (name: string) =>
  assignmentFixture.checks.find((check) => check.name === name)?.checkId;

describe("planCheckAssignment", () => {
  it("keeps the given order and assigns every check under the fixed policy", () => {
    const plan = planCheckAssignment(
      "fixed",
      assignmentFixture.checks,
      assignmentFixture.budget,
    );
    expect(plan.order).toEqual(assignmentFixture.checks.map((c) => c.checkId));
    expect(plan.skipped).toEqual([]);
  });

  it("ranks by impact and evidence per share of budget and skips settled checks", () => {
    const plan = planCheckAssignment(
      "adaptive",
      assignmentFixture.checks,
      assignmentFixture.budget,
    );
    expect(plan.skipped).toContainEqual({
      checkId: idOf("settings-recheck"),
      reason: "settled",
    });
    expect(plan.order.slice(0, 3)).toEqual(
      ["read-invoice-direct", "admin-route-denied", "profile-reflection"].map(
        idOf,
      ),
    );
    expect(
      plan.order.indexOf(idOf("update-email-other-user") ?? ""),
    ).toBeLessThan(plan.order.indexOf(idOf("read-invoice-export") ?? ""));
  });

  it("ranks a first test above a retest of the same weight that came back clean", () => {
    const base = { estimateMinutes: 10, estimateCostUsd: 1, impact: 4 };
    const plan = planCheckAssignment(
      "adaptive",
      [
        { ...base, checkId: "retest", evidence: "tested-clean" },
        { ...base, checkId: "first", evidence: "none" },
      ],
      assignmentFixture.budget,
    );
    expect(plan.order).toEqual(["first", "retest"]);
  });

  it("is deterministic for the same input", () => {
    const args = [
      "adaptive",
      assignmentFixture.checks,
      assignmentFixture.budget,
    ] as const;
    expect(planCheckAssignment(...args)).toEqual(planCheckAssignment(...args));
  });
});

describe("compareAssignmentArms", () => {
  const fixed = runArm("fixed");
  const adaptive = runArm("adaptive");
  const comparison = compareAssignmentArms(
    fixed,
    adaptive,
    assignmentFixture.checks,
  );

  it("scores every eligible check in both arms, including never-started ones", () => {
    expect(comparison.fixed.scored).toHaveLength(
      assignmentFixture.checks.length,
    );
    expect(comparison.adaptive.scored).toHaveLength(
      assignmentFixture.checks.length,
    );
    expect(fixed.view.revisionScope.requested).toEqual(
      adaptive.view.revisionScope.requested,
    );
  });

  it("keeps both arms within the same time and cost allowance", () => {
    const { minutes, costUsd, workerCap } = assignmentFixture.budget;
    for (const arm of [comparison.fixed, comparison.adaptive]) {
      expect(arm.budgetUsed.minutes).toBeLessThanOrEqual(minutes * workerCap);
      expect(arm.budgetUsed.costUsd).toBeLessThanOrEqual(costUsd);
    }
  });

  it("does not credit a finding the independent judge contradicted", () => {
    for (const arm of [comparison.fixed, comparison.adaptive])
      expect(arm.verifiedDiscoveries).not.toContain("profile-reflection");
  });

  it("shows a paired disagreement and keeps adaptive on verified results, not volume", () => {
    expect(comparison.disagreements.length).toBeGreaterThan(0);
    expect(comparison.adaptive.verifiedDiscoveries).toEqual([
      "email-takeover",
      "invoice-read",
    ]);
    expect(comparison.fixed.verifiedDiscoveries).toEqual(["invoice-read"]);
    expect(comparison.recommendation).toBe("keep");
  });

  it("rejects adaptive when it loses a verified discovery, even with more checks run", () => {
    const losing = {
      ...adaptive,
      grades: adaptive.grades.map((grade) => ({ ...grade, judge: null })),
    };
    expect(
      compareAssignmentArms(fixed, losing, assignmentFixture.checks)
        .recommendation,
    ).toBe("reject");
  });

  it("reports the paired outcome on the synthetic fixture", () => {
    expect(comparison).toMatchSnapshot();
  });
});
