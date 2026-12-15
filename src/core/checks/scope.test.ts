import { describe, expect, it } from "vitest";
import {
  previousScopeSnapshot,
  replayScopeCase,
  scopeCases,
  scopeOperations,
  selectionFor,
} from "./fixtures/scope";
import expected from "./fixtures/scope.expected.json";
import * as checks from "./index";

const { orders, export: exportRoute } = scopeOperations;

function scenario(name: string) {
  const found = scopeCases.find((c) => c.name === name);
  if (!found) throw new Error(`Unknown scope case ${name}`);
  return found;
}

function view(outcome: checks.LaunchOutcome) {
  return outcome.kind === "launched"
    ? {
        kind: outcome.kind,
        summary: checks.summarizeScope(outcome.snapshot),
        snapshot: outcome.snapshot,
      }
    : outcome;
}

describe("scope reconciliation across revisions", () => {
  it("matches the shared expected scope snapshots", () => {
    const actual = Object.fromEntries(
      scopeCases.map((scenario) => [
        scenario.name,
        view(replayScopeCase(scenario, checks)),
      ]),
    );
    expect(actual).toEqual(expected);
  });

  it("keeps a valid route and its verdict on an unchanged revision", () => {
    const outcome = view(replayScopeCase(scopeCases[0], checks));
    if (outcome.kind !== "launched") throw new Error("expected a launch");
    expect(outcome.summary.inherited).toEqual(["export", "orders"]);
    expect(outcome.summary.removed).toEqual([]);
  });

  it("removes a deleted route instead of carrying it forward", () => {
    const outcome = view(replayScopeCase(scenario("deleted-route"), checks));
    if (outcome.kind !== "launched") throw new Error("expected a launch");
    expect(outcome.summary.removed).toEqual(["export"]);
    expect(outcome.summary.inherited).toEqual(["orders"]);
  });

  it("does not mark routes of an application outside the launch as removed", () => {
    const previous = previousScopeSnapshot(checks);
    const other = {
      operationId: "billing",
      applicationId: "synthetic-other-app",
      resourceId: "/billing",
    };
    const snapshot = checks.reconcileScope({
      selection: {
        version: 1,
        source: "manual",
        revision: "r2",
        requested: [other],
        accepted: ["billing"],
        exclusions: [],
        baseline: null,
      },
      catalog: [other],
      previous,
    });
    expect(checks.summarizeScope(snapshot).removed).toEqual([]);
  });

  it("never inherits an old verdict for a route the baseline does not vouch for", () => {
    for (const name of ["changed-revision", "forged-baseline"]) {
      const outcome = view(replayScopeCase(scenario(name), checks));
      if (outcome.kind !== "launched") throw new Error("expected a launch");
      expect(outcome.summary.inherited).toEqual([]);
      expect(outcome.summary.excluded).toEqual(["export"]);
      expect(
        outcome.snapshot.handoff.operations.find(
          (entry) => entry.operationId === "export",
        )?.reason,
      ).toBe("unchanged-without-verified-baseline");
    }
  });

  it("rejects an inherited verdict when the route changed between revisions", () => {
    const previous = previousScopeSnapshot(checks);
    const moved = { ...exportRoute, resourceId: "/v2/export" };
    const snapshot = checks.reconcileScope({
      selection: selectionFor(
        {
          source: "change",
          revision: "r2",
          requested: [orders, moved],
          accepted: [],
          exclusions: [
            { operationId: "orders", reason: checks.UNCHANGED_SINCE_BASELINE },
            { operationId: "export", reason: checks.UNCHANGED_SINCE_BASELINE },
          ],
          baseline: "previous",
          unchanged: ["orders", "export"],
        },
        previous,
      ),
      catalog: [orders, moved],
      previous,
    });
    expect(checks.summarizeScope(snapshot).inherited).toEqual(["orders"]);
  });

  it("keeps unavailable snapshots, unready applications and no-change apart", () => {
    const kinds = scopeCases
      .filter(({ selection }) => !selection)
      .map((scenario) => replayScopeCase(scenario, checks).kind);
    expect(kinds).toEqual([
      "no-change",
      "snapshot-unavailable",
      "application-unready",
    ]);
    for (const kind of kinds) expect(kind).not.toBe("launched");
  });

  it("treats a tampered stored snapshot as unknown, not empty", () => {
    const previous = previousScopeSnapshot(checks);
    const tampered = structuredClone(previous);
    tampered.handoff.operations = [];
    expect(checks.readScopeSnapshot(tampered)).toEqual({ state: "unknown" });
    expect(checks.readScopeSnapshot(undefined)).toEqual({ state: "unknown" });
    const forged = structuredClone(previous);
    forged.settled = [
      ...forged.settled,
      { operationId: "admin", revision: "r1", checkId: "x", verdict: "denied" },
    ];
    expect(checks.readScopeSnapshot(forged)).toEqual({ state: "unknown" });
    const restamped = structuredClone(previous);
    restamped.settled = restamped.settled.map((entry) => ({
      ...entry,
      revision: "r0",
    }));
    expect(checks.readScopeSnapshot(restamped)).toEqual({ state: "unknown" });
  });

  it("grows outstanding work for a discovered operation without rewriting the requested scope", () => {
    const disabled = view(
      replayScopeCase(scenario("discovery-disabled"), checks),
    );
    const discovered = view(
      replayScopeCase(scenario("discovered-operation"), checks),
    );
    if (disabled.kind !== "launched" || discovered.kind !== "launched")
      throw new Error("expected launches");
    expect(discovered.summary.requested).toEqual(disabled.summary.requested);
    expect(discovered.snapshot.snapshotId).toBe(disabled.snapshot.snapshotId);
    expect(discovered.summary.outstanding).toEqual(["export", "orders"]);
    expect(disabled.summary.outstanding).toEqual(["orders"]);
    expect(
      checks.discoverOperation(discovered.snapshot, orders, "attack-surface"),
    ).toEqual(discovered.snapshot);
  });

  it("accepts the same typed scope for manual and change-based handoffs", () => {
    const shape = (source: "manual" | "change") =>
      checks.ScopeSelectionSchema.safeParse({
        version: 1,
        source,
        revision: "r2",
        requested: [orders],
        accepted: ["orders"],
        exclusions: [],
        baseline: {
          state: "unavailable",
          reason: "no-previous-successful-scan",
        },
      }).success;
    expect(shape("manual")).toBe(true);
    expect(shape("change")).toBe(true);
    expect(
      checks.ScopeSelectionSchema.safeParse({
        version: 1,
        source: "change",
        revision: "r2",
        requested: [orders, exportRoute],
        accepted: ["orders"],
        exclusions: [],
        baseline: null,
      }).success,
    ).toBe(false);
  });

  it("only settles open work, once", () => {
    const previous = previousScopeSnapshot(checks);
    expect(() =>
      checks.settleScopeOperation(previous, {
        operationId: "orders",
        checkId: "other",
        verdict: "verified",
      }),
    ).toThrow("already settled");
    const outcome = replayScopeCase(scopeCases[0], checks);
    if (outcome.kind !== "launched") throw new Error("expected a launch");
    expect(() =>
      checks.settleScopeOperation(outcome.snapshot, {
        operationId: "orders",
        checkId: "x",
        verdict: "denied",
      }),
    ).toThrow("not open work");
  });
});
