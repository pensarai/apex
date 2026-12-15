import { describe, expect, it } from "vitest";
import {
  type AgentManifestEntry,
  deriveSwarmCheck,
} from "../session/persistence";
import { buildSwarmAssessmentResult, swarmCoverage } from "./swarmCoverage";

function entry(
  id: string,
  status: AgentManifestEntry["status"],
): AgentManifestEntry {
  const target = `https://example.com/${id}`;
  const check = deriveSwarmCheck({ target, objectives: [`Test ${id}`] });
  return {
    id,
    checkId: check.checkId,
    check,
    name: id,
    target,
    vulnerabilityClass: "general",
    objective: `Test ${id}`,
    status,
    spawnedAt: "2026-01-01T00:00:00.000Z",
  };
}

describe("swarmCoverage", () => {
  it("is complete only when every worker finished its check", () => {
    expect(
      swarmCoverage([entry("a", "completed"), entry("b", "completed")])
        .complete,
    ).toBe(true);
  });

  it.each([
    ["failed", "blocked"],
    ["running", "unresolved"],
  ] as const)("leaves a %s worker's check untested", (status, verdict) => {
    const coverage = swarmCoverage([
      entry("a", "completed"),
      entry("b", status),
    ]);
    expect(coverage.complete).toBe(false);
    expect(coverage.checks[1]).toMatchObject({ verdict, tested: false });
  });

  it("leaves a worker without a valid stored check untested", () => {
    const { check: _check, ...legacy } = entry("a", "completed");
    const coverage = swarmCoverage([legacy]);
    expect(coverage.complete).toBe(false);
    expect(coverage.checks[0]).toMatchObject({
      verdict: "unresolved",
      tested: false,
    });
  });

  it("keys a check by its assignment, not by the worker that ran it", () => {
    const [first] = swarmCoverage([entry("a", "failed")]).checks;
    const [retry] = swarmCoverage([
      { ...entry("a", "completed"), id: "retry" },
    ]).checks;
    expect(retry?.checkId).toBe(first?.checkId);
    expect(retry?.checkId).toMatch(/^check:v1:[a-f0-9]{64}$/);
  });

  it("records verified and denied verdict events in buildSwarmAssessmentResult", () => {
    const a = entry("a", "completed");
    const b = entry("b", "completed");
    const c = entry("c", "completed");
    const result = buildSwarmAssessmentResult([a, b, c], {
      snapshotId: "snap-1",
      revision: "swarm:default",
      findings: [{ checkId: a.checkId, id: "finding-1", causeId: "cause-a" }],
      verdicts: [{ checkId: b.checkId!, verdict: "denied" }],
    });
    expect(result.status).toBe("partially-tested");
    expect(result.isClean).toBe(false);
    expect(result.revisionScope.attempted).toHaveLength(3);
    expect(result.revisionScope.settled).toEqual(
      [a.checkId!, b.checkId!].sort(),
    );
    expect(result.findings).toEqual([
      {
        causeId: "cause-a",
        checkIds: [a.checkId!],
        retestStatus: "not-retested",
        fixVerified: false,
      },
    ]);
    const deniedCheck = result.checks.find((ch) => ch.checkId === b.checkId);
    expect(deniedCheck?.verdict).toBe("denied");
    expect(deniedCheck?.settled).toBe(true);
    expect(deniedCheck?.observations).toContain("denied");
    const openCheck = result.checks.find((ch) => ch.checkId === c.checkId);
    expect(openCheck?.settled).toBe(false);
  });
});
