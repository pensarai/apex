import { existsSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Tool } from "ai";
import { describe, expect, it } from "vitest";
import { inProcessSubagentSpawner } from "../harness/subagentSpawner";
import type { SessionInfo } from "../session";
import { createAttackSurfaceReport } from "./createAttackSurfaceReport";
import {
  documentBoundary,
  documentComponent,
  documentFlow,
  reviewTopologyRecords,
} from "./documentTopology";
import type { ToolContext } from "./types";

function makeCtx(): ToolContext {
  const root = mkdtempSync(join(tmpdir(), "apex-report-"));
  return {
    subagentSpawner: inProcessSubagentSpawner,
    session: {
      id: "ses_test",
      targets: ["https://console.example"],
      rootPath: root,
    } as unknown as SessionInfo,
    agentCwd: root,
    target: "https://console.example",
  };
}

async function run(t: Tool, input: Record<string, unknown>) {
  return (await t.execute?.(
    { toolCallDescription: "test", ...input },
    { toolCallId: "tc", messages: [] },
  )) as Record<string, unknown>;
}

const report = {
  summary: { totalAssets: 2, totalDomains: 1, analysisComplete: true },
  discoveredAssets: ["console.example"],
  targets: [],
  keyFindings: [],
};
const evidence = [{ source: "source", detail: "IaC", ref: "infra/vpc.ts" }];
const component = {
  exposure: "public",
  atStake: "Tenant data.",
  trustAssumptions: [],
  evidence,
};

/** The report with every open review issue named as a limitation, as an agent that cannot resolve them would send it. */
const withLimitations = (ctx: ToolContext) => ({
  ...report,
  limitations: reviewTopologyRecords(ctx)
    .filter((i) => i.blocking)
    .map((i) => ({
      issue: `${i.check}: ${i.subject}`,
      reason: "No source for it in this run.",
    })),
});

describe("create_attack_surface_report", () => {
  it("writes topology.mmd rendered from the documented records", async () => {
    const ctx = makeCtx();
    await run(documentBoundary(ctx), {
      name: "Private",
      kind: "subnet",
      evidence,
    });
    await run(documentComponent(ctx), {
      ...component,
      name: "Console Web",
      kind: "application",
      boundary: "Private",
    });
    await run(documentComponent(ctx), {
      ...component,
      name: "Aurora",
      kind: "database",
      boundary: "Private",
      exposure: "private",
      usedBy: ["Console Web"],
    });
    await run(documentFlow(ctx), {
      from: "Console Web",
      to: "Aurora",
      label: "SQL",
      evidence,
    });

    const result = await run(
      createAttackSurfaceReport(ctx),
      withLimitations(ctx),
    );

    expect(result.diagramPath).toBe(join(ctx.session.rootPath, "topology.mmd"));
    const diagram = readFileSync(result.diagramPath as string, "utf8");
    expect(diagram).toMatch(/^flowchart LR\n/);
    expect(diagram).toContain('subgraph b_private["Private (subnet)"]');
    expect(diagram).toContain('c_console_web -->|"SQL"| c_aurora');
  });

  it("writes no diagram for an agent that documented no topology", async () => {
    const ctx = makeCtx();
    const result = await run(createAttackSurfaceReport(ctx), report);
    expect(result.diagramPath).toBeUndefined();
    expect(existsSync(join(ctx.session.rootPath, "topology.mmd"))).toBe(false);
  });

  it("omits host resultsPath and diagramPath when backends.sandboxed is true", async () => {
    const base = makeCtx();
    const ctx: ToolContext = {
      ...base,
      backends: { sandboxed: true } as ToolContext["backends"],
    };
    await run(documentBoundary(ctx), {
      name: "Private",
      kind: "subnet",
      evidence,
    });
    await run(documentComponent(ctx), {
      ...component,
      name: "Console Web",
      kind: "application",
      boundary: "Private",
    });

    const result = await run(
      createAttackSurfaceReport(ctx),
      withLimitations(ctx),
    );
    expect(result.success).toBe(true);
    expect(result.resultsPath).toBeUndefined();
    expect(result.diagramPath).toBeUndefined();
    expect(JSON.stringify(result)).not.toContain(ctx.session.rootPath);
    expect(
      existsSync(join(ctx.session.rootPath, "attack-surface-results.json")),
    ).toBe(true);
    expect(existsSync(join(ctx.session.rootPath, "topology.mmd"))).toBe(true);
  });

  describe("with review issues open", () => {
    const setup = async () => {
      const ctx = makeCtx();
      await run(documentBoundary(ctx), {
        name: "Private",
        kind: "subnet",
        evidence,
      });
      await run(documentComponent(ctx), {
        ...component,
        name: "Console Web",
        kind: "application",
        boundary: "Private",
      });
      const resultsPath = join(
        ctx.session.rootPath,
        "attack-surface-results.json",
      );
      return { ctx, resultsPath };
    };

    it("writes no report and names each open issue with its fix", async () => {
      const { ctx, resultsPath } = await setup();
      const open = reviewTopologyRecords(ctx).filter((i) => i.blocking);
      expect(open.length).toBeGreaterThan(0);

      const result = await run(createAttackSurfaceReport(ctx), report);

      expect(result.success).toBe(false);
      expect(result.issues).toEqual(
        open.map((i) => ({ issue: `${i.check}: ${i.subject}`, fix: i.fix })),
      );
      expect(existsSync(resultsPath)).toBe(false);
    });

    it("stays refused while one open issue is not named in limitations", async () => {
      const { ctx, resultsPath } = await setup();
      const { limitations } = withLimitations(ctx);
      expect(limitations.length).toBeGreaterThan(1);

      const result = await run(createAttackSurfaceReport(ctx), {
        ...report,
        limitations: limitations.slice(1),
      });

      expect(result.success).toBe(false);
      expect(result.issues).toEqual([
        expect.objectContaining({ issue: limitations[0]?.issue }),
      ]);
      expect(existsSync(resultsPath)).toBe(false);
    });

    it("writes the report with its limitations once every open issue is named", async () => {
      const { ctx, resultsPath } = await setup();
      const sent = withLimitations(ctx);

      const result = await run(createAttackSurfaceReport(ctx), sent);

      expect(result.success).toBe(true);
      expect(JSON.parse(readFileSync(resultsPath, "utf8")).limitations).toEqual(
        sent.limitations,
      );
    });
  });
});
