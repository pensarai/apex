import { describe, expect, it } from "vitest";
import { coverageCases, replayCoverageFixture } from "./fixtures/coverage";
import * as checks from "./index";

async function readFixture(name: (typeof coverageCases)[number]["name"]) {
  const fixture = coverageCases.find((scenario) => scenario.name === name);
  if (!fixture) throw new Error("Unknown coverage fixture");
  const guard = new checks.ActorHandoffCoordinator({
    hostId: "apex-local-mcp-inherited",
  });
  const { input } = await replayCoverageFixture(fixture, checks, (check) =>
    guard.runCheckWithActorGuard(check),
  );
  return { ...input, revision: "v1", snapshotId: name };
}

describe("buildAssessmentResultView", () => {
  it.each([
    ["accessible-export", "issues-found", "Issues found", 1, "verified", 0],
    ["two-denials", "clean", "Clean", 0, "denied", 0],
    [
      "unreachable-export",
      "partially-tested",
      "Partially tested",
      0,
      "blocked",
      1,
    ],
    [
      "missing-worker",
      "partially-tested",
      "Partially tested",
      0,
      "unresolved",
      1,
    ],
    [
      "invalid-identity",
      "partially-tested",
      "Partially tested",
      0,
      "blocked",
      1,
    ],
    [
      "missing-observation",
      "partially-tested",
      "Partially tested",
      0,
      "unresolved",
      1,
    ],
    ["excluded-export", "clean", "Clean", 0, "excluded", 0],
  ] as const)("reconciles %s", async (name, status, label, findings, verdict, open) => {
    const input = await readFixture(name);
    const result = checks.buildAssessmentResultView(input);
    const exportId = input.requested.find(
      ({ check }) => check.assignment.operationId === "export",
    )?.check.checkId;
    expect(result.status).toBe(status);
    expect(result.statusLabel).toBe(label);
    expect(result.isClean).toBe(status === "clean");
    expect(result.headline).toContain(`${label}. ${findings}`);
    expect(result.headline).toContain(`${open} open required check`);
    expect(result.findings).toHaveLength(findings);
    expect(
      result.checks.find(({ checkId }) => checkId === exportId)?.verdict,
    ).toBe(verdict);
    expect(result.openChecks).toHaveLength(open);
    expect(result.revisionScope.remaining).toEqual(open ? [exportId] : []);
    if (findings) expect(result.findings[0]?.checkIds).toEqual([exportId]);
    if (open) expect(result.headline).not.toMatch(/clean/i);
  });

  it("leaves a completed not-tested decision open", async () => {
    const input = await readFixture("unreachable-export");
    const events = input.events.map(
      (event): checks.CheckEvent =>
        event.kind === "decision" && event.verdict === "blocked"
          ? {
              version: event.version,
              eventId: event.eventId,
              checkId: event.checkId,
              attemptId: event.attemptId,
              kind: "decision",
              verdict: "not-tested",
            }
          : event,
    );
    const result = checks.buildAssessmentResultView({ ...input, events });
    expect(result.status).toBe("partially-tested");
    expect(result.isClean).toBe(false);
    expect(result.headline).not.toMatch(/clean/i);
    expect(result.openChecks).toMatchObject([
      { operationId: "export", verdict: "not-tested", blocker: null },
    ]);
  });

  it.each([
    ["completed", "partially-tested", "Partially tested"],
    ["failed", "failed", "Assessment failed"],
    ["cancelled", "cancelled", "Assessment cancelled"],
  ] as const)("keeps open work and supported findings on a %s run", async (runOutcome, status, label) => {
    const input = await readFixture("accessible-export");
    const directId = input.requested[0].check.checkId;
    const result = checks.buildAssessmentResultView({
      ...input,
      runOutcome,
      events: input.events.filter(({ checkId }) => checkId !== directId),
    });
    expect(result).toMatchObject({
      status,
      isClean: false,
      statusLabel: label,
      headline: `${label}. 1 finding recorded; 1 open required check. Report not requested.`,
      openChecks: [{ checkId: directId, verdict: "unresolved" }],
      findings: [{ causeId: "synthetic-read-access" }],
    });
  });

  it("keeps settled evidence references in a cancelled assessment snapshot", async () => {
    const input = await readFixture("two-denials");
    const [finished, open] = input.requested;
    const events = input.events.filter(
      ({ checkId }) => checkId === finished.check.checkId,
    );
    const decision = events.find((event) => event.kind === "decision");
    if (!decision || !("evidenceIds" in decision))
      throw new Error("Fixture is missing a supported verdict");

    const snapshot = checks.AssessmentResultViewSchema.parse(
      JSON.parse(
        JSON.stringify(
          checks.buildAssessmentResultView({
            ...input,
            events,
            runOutcome: "cancelled",
          }),
        ),
      ),
    );

    expect(snapshot.status).toBe("cancelled");
    expect(
      snapshot.checks.find(({ checkId }) => checkId === finished.check.checkId),
    ).toMatchObject({
      verdict: "denied",
      settled: true,
      evidenceIds: decision.evidenceIds,
    });
    expect(
      snapshot.checks.find(({ checkId }) => checkId === open.check.checkId),
    ).not.toHaveProperty("evidenceIds");
  });

  it("does not count historical coverage as testing on an unchanged revision", () => {
    const historicalCoverage = {
      priorRevisions: ["v0"],
      settledCheckIds: ["prior-check"],
      note: "Recorded on v0",
    };
    const result = checks.buildAssessmentResultView({
      snapshotId: "unchanged",
      revision: "v1",
      noChange: true,
      requested: [],
      events: [],
      historicalCoverage,
    });
    expect(result).toMatchObject({
      status: "no-change",
      statusLabel: "No change",
      isClean: false,
      headline:
        "No change. 0 findings recorded; 0 open required checks. Report not requested.",
      revisionScope: {
        requested: [],
        excluded: [],
        attempted: [],
        settled: [],
        remaining: [],
      },
      historicalCoverage,
      openChecks: [],
    });
    expect(
      checks.buildAssessmentResultView({
        ...result,
        requested: [],
        events: [],
      }).status,
    ).toBe("partially-tested");
  });

  it("keeps a missing report independent from fully settled checks", async () => {
    const result = checks.buildAssessmentResultView({
      ...(await readFixture("two-denials")),
      reportDelivery: { state: "missing", reportId: "expected-report" },
    });
    expect(result.isClean).toBe(true);
    expect(result.reportDelivery).toEqual({
      state: "missing",
      reportId: "expected-report",
      label: "Report missing",
    });
    expect(result.headline).toContain("Report missing.");
  });

  it("rejects stale revision work and a persisted clean claim with open checks", async () => {
    const input = await readFixture("missing-worker");
    expect(() =>
      checks.buildAssessmentResultView({ ...input, revision: "v2" }),
    ).toThrow("Requested check does not belong to this revision");
    const result = checks.buildAssessmentResultView(input);
    expect(
      checks.AssessmentResultViewSchema.safeParse({
        ...result,
        status: "clean",
        isClean: true,
      }).success,
    ).toBe(false);
  });
});

describe("assessment snapshot transitions", () => {
  it("settles only retried work in a new snapshot and preserves the original", async () => {
    const before = await readFixture("unreachable-export");
    const after = await readFixture("accessible-export");
    const previous = checks.buildAssessmentResultView({
      ...before,
      reportDelivery: { state: "ready", reportId: "previous-report" },
    });
    const original = structuredClone(previous);
    const ids = previous.revisionScope.remaining;
    const { current, history } = checks.applyTargetedRetry(previous, {
      snapshotId: "retried",
      requested: after.requested.filter(({ check }) =>
        ids.includes(check.checkId),
      ),
      events: after.events.filter(({ checkId }) => ids.includes(checkId)),
    });
    expect(history).toEqual([original]);
    expect(previous).toEqual(original);
    expect(current).toMatchObject({
      snapshotId: "retried",
      previousSnapshotId: previous.snapshotId,
      status: "issues-found",
      revisionScope: {
        requested: previous.revisionScope.requested,
        remaining: [],
      },
      openChecks: [],
      findings: [{ causeId: "synthetic-read-access", checkIds: ids }],
      reportDelivery: { state: "not-requested", reportId: null },
    });
    expect(current.revisionScope.settled).toHaveLength(2);
  });

  it.each([
    "fixed",
    "still-vulnerable",
    "failed",
    "inconclusive",
  ] as const)("records the %s retest without rewriting the original assessment", async (outcome) => {
    const previous = checks.buildAssessmentResultView(
      await readFixture("accessible-export"),
    );
    const transition = {
      snapshotId: "retested",
      causeId: "synthetic-read-access",
      outcome,
    };
    const current = checks.applyRetestTransition(previous, transition);
    expect(current.previousSnapshotId).toBe(previous.snapshotId);
    expect(current.revisionScope).toEqual(previous.revisionScope);
    expect(previous.findings[0]?.retestStatus).toBe("not-retested");
    expect(current.findings[0]).toMatchObject({
      retestStatus: outcome,
      fixVerified: outcome === "fixed",
    });
    expect(() =>
      checks.applyRetestTransition(previous, {
        ...transition,
        causeId: "unknown",
      }),
    ).toThrow("Retest does not belong to a finding in this snapshot");
    expect(
      checks.AssessmentFindingSchema.safeParse({
        ...current.findings[0],
        fixVerified: outcome !== "fixed",
      }).success,
    ).toBe(false);
  });
});
