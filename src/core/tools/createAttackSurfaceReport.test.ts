import { existsSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Tool } from "ai";
import { describe, expect, it } from "vitest";
import { AgentEventBus } from "../eventBus";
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
  outcome: "complete",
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

  const spawned = (bus: AgentEventBus, subagentId: string, ok = true) => {
    bus.emit("subagent-spawn", {
      subagentId,
      input: {},
      parentToolCallId: `tc_${subagentId}`,
    });
    bus.emit("subagent-complete", {
      subagentId,
      status: ok ? "completed" : "failed",
    });
    bus.emit("tool-result", {
      toolCallId: `tc_${subagentId}`,
      toolName: "spawn_recon_agent",
      result: { success: ok },
    });
  };
  const boundaryBy = (ctx: ToolContext, subagentId: string, name: string) =>
    run(documentBoundary({ ...ctx, subagentId }), {
      name,
      kind: "subnet",
      evidence,
    });

  it("refuses complete while the last wave of workers was still adding records, and accepts it after a wave that adds none", async () => {
    const eventBus = new AgentEventBus();
    const ctx = { ...makeCtx(), eventBus };
    const tool = createAttackSurfaceReport(ctx);
    spawned(eventBus, "w1");
    await boundaryBy(ctx, "w1", "Private");
    eventBus.emit("step-finish", { messages: [] });

    const refused = await run(tool, withLimitations(ctx));
    expect(refused).toMatchObject({
      success: false,
      issues: [{ issue: "last wave added records: 1" }],
    });
    const left = {
      ...withLimitations(ctx),
      limitations: [
        ...withLimitations(ctx).limitations,
        { issue: "last wave added records: 1", reason: "Out of budget." },
      ],
    };
    expect((await run(tool, left)).success).toBe(false);
    expect(await run(tool, { ...left, outcome: "incomplete" })).toMatchObject({
      success: true,
      outcome: "incomplete",
    });
    const saved = JSON.parse(
      readFileSync(
        join(ctx.session.rootPath, "attack-surface-results.json"),
        "utf-8",
      ),
    );
    expect(saved.summary.analysisComplete).toBe(false);

    spawned(eventBus, "w2");
    eventBus.emit("step-finish", { messages: [] });
    expect(await run(tool, withLimitations(ctx))).toMatchObject({
      success: true,
      outcome: "complete",
    });
  });

  it("refuses incomplete while a mapped component has no threat model and the map has no threats, and accepts blocked", async () => {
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
    const refused = await run(createAttackSurfaceReport(ctx), {
      ...withLimitations(ctx),
      outcome: "incomplete",
    });
    expect(refused).toMatchObject({
      success: false,
      issues: [{ issue: "no-threats: Console Web" }],
    });
    expect(refused.message).toContain("threat modeling was not started");
    expect(
      await run(createAttackSurfaceReport(ctx), {
        ...withLimitations(ctx),
        outcome: "blocked",
      }),
    ).toMatchObject({ success: true, outcome: "blocked" });
  });

  it("refuses the report over a failed worker until it is named as a limitation", async () => {
    const eventBus = new AgentEventBus();
    const ctx = { ...makeCtx(), eventBus };
    const tool = createAttackSurfaceReport(ctx);
    spawned(eventBus, "w1", false);
    expect(await run(tool, report)).toMatchObject({
      success: false,
      issues: [{ issue: "worker failed: w1" }],
    });
    expect(
      await run(tool, {
        ...report,
        outcome: "incomplete",
        limitations: [{ issue: "worker failed: w1", reason: "Timed out." }],
      }),
    ).toMatchObject({ success: true });
  });

  it("records tools that failed on every call and evidence that was never available", async () => {
    const eventBus = new AgentEventBus();
    const ctx = { ...makeCtx(), eventBus };
    const tool = createAttackSurfaceReport(ctx);
    for (const id of ["a", "b"])
      eventBus.emit("tool-result", {
        toolCallId: id,
        toolName: "web_search",
        result: { success: false, error: "no key" },
        subagentId: "w1",
      });
    eventBus.emit("tool-result", {
      toolCallId: "c",
      toolName: "create_attack_surface_report",
      result: { success: false, issues: [] },
    });
    await boundaryBy(ctx, "lead", "Private");
    const result = await run(tool, withLimitations(ctx));
    expect(result.limitations).toEqual([
      "web_search failed on every call (2); nothing in the map rests on it.",
      "No record cites cloud inventory; infrastructure facts rest on source and inference.",
      "1 of 1 boundaries, controls and boundary-crossing flows were not checked by an independent verifier.",
      "No credentials were supplied; nothing was checked signed in.",
    ]);
  });
});
