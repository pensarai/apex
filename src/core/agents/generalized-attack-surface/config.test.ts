import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { nativeAgentDefinition } from "../../harness/agentSpawn";
import type { SpecializedAgentInput } from "../../harness/types";
import { getTaskStore, type TaskStore, withTaskStore } from "../../tasks";
import { generalizedAttackSurfaceConfig } from "./config";
import { runGeneralizedReconToReport } from "./task";

describe("generalized-attack-surface config", () => {
  it("lets the lead run twelve workers at once", () => {
    expect(generalizedAttackSurfaceConfig.limits.subagentConcurrency).toBe(12);
  });

  it("declares the shared goals capability", () => {
    expect(generalizedAttackSurfaceConfig.goals).toBe(true);
  });

  it("keeps an unbound run without goal tools or a goal acceptance hook", () => {
    const rootPath = mkdtempSync(join(tmpdir(), "recon-goals-"));
    try {
      const definition = nativeAgentDefinition(
        generalizedAttackSurfaceConfig,
        { target: "https://acme.example" },
        "",
      );
      const input: SpecializedAgentInput = {
        model: "fixture-model",
        session: {
          id: "ses_recon",
          version: "test",
          time: { created: 0, updated: 0 },
          rootPath,
          logsPath: join(rootPath, "logs"),
          findingsPath: join(rootPath, "findings"),
          scratchpadPath: join(rootPath, "scratchpad"),
          pocsPath: join(rootPath, "pocs"),
          targets: [],
          config: {},
        },
      };
      const state = definition.createState?.(input);
      if (!state) throw new Error("Missing native agent state");
      try {
        expect(definition.activeTools(input, state)).not.toContain(
          "update_goal",
        );
        expect(definition.onTurnCandidate?.(input, state)).toBeUndefined();
        expect(definition.system?.(input, state)).not.toContain("# Goals");
      } finally {
        definition.dispose?.(state);
      }
    } finally {
      rmSync(rootPath, { recursive: true, force: true });
    }
  });

  it("ends the run through the report tool, which the harness holds while background workers run", async () => {
    expect(generalizedAttackSurfaceConfig.runEndingTools).toEqual([
      "create_attack_surface_report",
    ]);
    const stops = [
      generalizedAttackSurfaceConfig.hooks?.stopWhen?.(
        {} as never,
        {} as never,
      ),
    ].flat();
    const step = (toolName: string) => ({ toolCalls: [{ toolName }] });
    const stopped = async (steps: unknown[]) =>
      (await Promise.all(stops.map((stop) => stop?.({ steps } as never)))).some(
        Boolean,
      );
    expect(await stopped([step("create_attack_surface_report")])).toBe(false);
    expect(await stopped(Array(10_000).fill(step("execute_command")))).toBe(
      true,
    );
  });

  it("adds shared task board prompt guidance only when a TaskStore is bound", () => {
    const prompt = generalizedAttackSurfaceConfig.prompt;
    if (!("build" in prompt)) throw new Error("Expected dynamic prompt");
    const run = {
      session: {
        id: "ses_recon",
        rootPath: "/tmp/recon",
        targets: ["https://app.example"],
        config: {},
      },
    } as never;
    const withoutStore = prompt.build({ target: "https://app.example" }, run);
    expect(withoutStore.system).not.toContain("shared task board");

    const stub = {} as TaskStore;
    const withStore = withTaskStore(
      () => stub,
      () => prompt.build({ target: "https://app.example" }, run),
    );
    expect(withStore.system).toContain("shared task board");
  });

  it("binds a local TaskStore in runGeneralizedReconToReport and preserves a host store", async () => {
    const root = mkdtempSync(join(tmpdir(), "apex-recon-tasks-"));
    try {
      const baseInput = {
        target: "https://app.example",
        model: "fixture-model",
        session: {
          id: "ses_recon_root",
          rootPath: root,
          targets: ["https://app.example"],
          config: {},
        },
      } as never;

      let localStore: TaskStore | undefined;
      await runGeneralizedReconToReport(baseInput, () => ({
        consume: async () => {
          localStore = getTaskStore("ses_recon_worker");
          return {
            results: { targets: [] } as never,
            targets: [],
            resultsPath: join(root, "attack-surface-results.json"),
            assetsPath: join(root, "assets"),
          };
        },
      }));
      expect(localStore?.sessionId).toBe("ses_recon_worker");

      const hostStore = { sessionId: "ses_host" } as TaskStore;
      let observedHost: TaskStore | undefined;
      await withTaskStore(
        () => hostStore,
        () =>
          runGeneralizedReconToReport(baseInput, () => ({
            consume: async () => {
              observedHost = getTaskStore("ses_recon_root");
              return {
                results: { targets: [] } as never,
                targets: [],
                resultsPath: join(root, "attack-surface-results.json"),
                assetsPath: join(root, "assets"),
              };
            },
          })),
      );
      expect(observedHost).toBe(hostStore);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
