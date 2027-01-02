import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Tool } from "ai";
import { describe, expect, it } from "vitest";
import type { SubagentSpawner } from "../harness/subagentSpawner";
import type { SessionInfo } from "../session";
import { createAttackSurfaceReport } from "./createAttackSurfaceReport";
import {
  documentBoundary,
  documentComponent,
  documentFlow,
  updateRecord,
} from "./documentTopology";
import { loadTopology } from "./topologyRecords";
import type { ToolContext } from "./types";
import { verifyRecords } from "./verifyRecords";

const evidence = [
  { source: "source", detail: "accounts", ref: "infra/accounts.ts" },
];

function makeCtx(verdict: string, tasks: string[] = []): ToolContext {
  const root = mkdtempSync(join(tmpdir(), "apex-verify-"));
  const spawner = {
    spawnMany: <T, R>(
      items: readonly T[],
      worker: (item: T, i: number) => Promise<R>,
    ) => Promise.all(items.map(worker)),
    spawn: async (opts: { spec: { task: string } }) => {
      tasks.push(opts.spec.task);
      return {
        verdicts: [...opts.spec.task.matchAll(/Claim (\S+):/g)].map((m) => ({
          id: m[1],
          verdict,
          reason: "infra/accounts.ts:12 defines three accounts.",
          note: "It says two accounts; the file defines three.",
        })),
      };
    },
  } as unknown as SubagentSpawner;
  return {
    model: "test-model",
    subagentSpawner: spawner,
    session: {
      id: "ses_test",
      targets: ["https://console.example"],
      rootPath: root,
    } as unknown as SessionInfo,
    agentCwd: root,
  };
}

async function run(t: Tool, input: Record<string, unknown>) {
  return (await t.execute?.(
    { toolCallDescription: "test", ...input },
    { toolCallId: "tc", messages: [] },
  )) as Record<string, unknown>;
}

const boundary = (ctx: ToolContext) =>
  run(documentBoundary(ctx), {
    name: "AWS account",
    kind: "account",
    description: "Every stage shares one account.",
    evidence,
  });

describe("verify_records", () => {
  it("with no ids checks every boundary, control and boundary-crossing flow that has no verdict", async () => {
    const tasks: string[] = [];
    const ctx = makeCtx("confirmed", tasks);
    for (const name of ["Edge", "Private"])
      await run(documentBoundary(ctx), {
        name,
        kind: "network",
        description: `${name} network.`,
        evidence,
      });
    for (const [name, in_] of [
      ["Web", "Edge"],
      ["API", "Private"],
      ["Worker", "Private"],
    ])
      await run(documentComponent(ctx), {
        name,
        kind: "service",
        boundary: in_,
        exposure: "private",
        description: `${name} service.`,
        evidence,
      });
    for (const [from, to] of [
      ["Web", "API"],
      ["API", "Worker"],
    ])
      await run(documentFlow(ctx), {
        from,
        to,
        label: "calls",
        protocol: "https",
        carries: "requests",
        authentication: "none",
        evidence,
      });
    const first = await run(verifyRecords(ctx), {});
    expect(first).toMatchObject({ confirmed: 3, notChecked: [] });
    const claims = tasks.join("\n");
    expect(claims).toContain('"Web → API"');
    expect(claims).not.toContain('"API → Worker"');

    tasks.length = 0;
    await run(verifyRecords(ctx), {});
    expect(tasks).toEqual([]);
  });

  it.each([
    [[]],
    [[""]],
  ])("treats ids %j as no ids, for providers that require every parameter", async (ids) => {
    const tasks: string[] = [];
    const ctx = makeCtx("confirmed", tasks);
    await boundary(ctx);
    expect(await run(verifyRecords(ctx), { ids })).toMatchObject({
      confirmed: 1,
      notChecked: [],
    });
  });

  it("gives the verifier what the record states and cites, not the author's evidence detail, and saves the verdict", async () => {
    const tasks: string[] = [];
    const ctx = makeCtx("confirmed", tasks);
    const { id } = await boundary(ctx);
    const result = await run(verifyRecords(ctx), { ids: [id] });
    expect(result).toMatchObject({ confirmed: 1, notChecked: [] });
    expect(tasks[0]).toContain("Every stage shares one account.");
    expect(tasks[0]).toContain("cited: infra/accounts.ts");
    expect(tasks[0]).not.toContain('"accounts"');
    expect(
      loadTopology(ctx.session.rootPath).boundaries[0]?.check,
    ).toMatchObject({ verdict: "confirmed" });
  });

  it("holds the report back while a contradicted record stands, and clears the verdict when the record changes", async () => {
    const ctx = makeCtx("contradicted");
    const { id } = await boundary(ctx);
    expect(await run(verifyRecords(ctx), { ids: [id] })).toMatchObject({
      contradicted: 1,
      verdicts: [{ id, verdict: "contradicted" }],
    });
    const report = {
      summary: { totalAssets: 0, totalDomains: 0, analysisComplete: true },
      discoveredAssets: [],
      targets: [],
      keyFindings: [],
      outcome: "complete",
    };
    const refused = await run(createAttackSurfaceReport(ctx), report);
    expect(refused.success).toBe(false);
    expect(JSON.stringify(refused.issues)).toContain(
      "contradicted: AWS account",
    );
    await run(updateRecord(ctx), {
      kind: "boundary",
      id,
      changes: { description: "Production, staging and dev are separate." },
      evidence,
    });
    expect(
      loadTopology(ctx.session.rootPath).boundaries[0]?.check,
    ).toBeUndefined();
    expect(
      JSON.stringify(
        (await run(createAttackSurfaceReport(ctx), report)).issues ?? [],
      ),
    ).not.toContain("contradicted");
  });

  it.each([
    ["confirmed", "It says two accounts; the file defines three."],
    ["contradicted", undefined],
  ])("keeps a wording note on a %s record: %s", async (verdict, note) => {
    const ctx = makeCtx(verdict);
    await boundary(ctx);
    const result = await run(verifyRecords(ctx), {});
    const check = loadTopology(ctx.session.rootPath).boundaries[0]?.check;
    expect(check).toMatchObject({ verdict });
    expect((check as { note?: string }).note).toBe(note);
    expect(result.notes).toHaveLength(note ? 1 : 0);
  });

  it("waits for the workers still documenting the map", async () => {
    const tasks: string[] = [];
    const ctx = makeCtx("confirmed", tasks);
    const { id } = await boundary(ctx);
    (ctx.subagentSpawner as { liveChildren?: unknown }).liveChildren = () => [
      { childId: "ses_w", name: "Infrastructure controls" },
    ];
    await expect(run(verifyRecords(ctx), { ids: [id] })).rejects.toThrow(
      /Infrastructure controls/,
    );
    expect(tasks).toHaveLength(0);
  });

  it("fails on an id that is not a documented record", async () => {
    const ctx = makeCtx("confirmed");
    await expect(
      run(verifyRecords(ctx), { ids: ["bnd_nope"] }),
    ).rejects.toThrow(/bnd_nope/);
  });
});
