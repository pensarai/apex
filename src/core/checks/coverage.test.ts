import { describe, expect, it, vi } from "vitest";
import { buildPentestReport, renderJson, renderMarkdown } from "../report";
import { swarmCoverage } from "../workflows/swarmCoverage";
import { coverageCases, replayCoverageFixture } from "./fixtures/coverage";
import expected from "./fixtures/coverage.expected.json";
import * as checks from "./index";

describe("local Apex check coverage replay", () => {
  it("matches the shared snapshot without changing the published reports or operations", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-01-01T00:00:00Z"));
    try {
      const guard = new checks.ActorHandoffCoordinator({
        hostId: "apex-local-mcp-inherited",
      });
      const snapshots = {};
      for (const scenario of coverageCases) {
        const { input, actions } = await replayCoverageFixture(
          scenario,
          checks,
          (check) => guard.runCheckWithActorGuard(check),
        );
        const manifest = input.requested.flatMap(({ check }) => {
          const operation = check.assignment.operationId;
          if (!actions.includes(operation)) return [];
          return [
            {
              id: operation,
              check,
              checkId: check.checkId,
              name: operation,
              target: "synthetic-target",
              vulnerabilityClass: "general",
              objective: operation,
              status:
                scenario.name === "unreachable-export" && operation === "export"
                  ? ("failed" as const)
                  : ("completed" as const),
              spawnedAt: new Date().toISOString(),
            },
          ];
        });
        function published() {
          const coverage = swarmCoverage(manifest);
          const report = buildPentestReport([], {
            target: "synthetic-target",
            model: "fixture",
            sessionId: "synthetic-session",
            mode: "blackbox",
            coverage: {
              status: coverage.complete ? "complete" : "incomplete",
              checks: coverage.checks,
            },
          });
          return [renderJson(report), renderMarkdown(report)];
        }
        const before = published();
        const beforeActions = [...actions];
        const beforeInput = structuredClone(input);
        const shadow = checks.summarizeCheckCoverage(input);
        expect(published()).toEqual(before);
        expect(actions).toEqual(beforeActions);
        expect(input).toEqual(beforeInput);
        Object.assign(snapshots, { [scenario.name]: { actions, ...shadow } });
      }
      expect(snapshots).toEqual(expected);
    } finally {
      vi.useRealTimers();
    }
  });
});
