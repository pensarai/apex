import { mkdirSync, mkdtempSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Tool } from "ai";
import { describe, expect, it, vi } from "vitest";
import { inProcessSubagentSpawner } from "../harness/subagentSpawner";
import type { SessionInfo } from "../session";
import {
  describeMapForWorker,
  documentBoundary,
  documentComponent,
  documentControl,
  documentFlow,
  documentThreat,
  mergeRecords,
  readDocumentedTopology,
  retireRecord,
  reviewTopologyRecords,
  updateRecord,
} from "./documentTopology";
import { assertedBySchema } from "./topologyRecordSchemas";
import {
  componentRecordSchema,
  controlRecordSchema,
  diffTopology,
  loadTopology,
  readRecordFiles,
  resolveTopology,
  seedFromBaseline,
  writeClientArtifacts,
  writeRecord,
  writeRecordFiles,
} from "./topologyRecords";
import type { ToolContext } from "./types";

function makeCtx(id = "ses_base"): ToolContext {
  const root = mkdtempSync(join(tmpdir(), "apex-records-"));
  return {
    subagentSpawner: inProcessSubagentSpawner,
    session: {
      id,
      targets: ["https://app.example"],
      rootPath: root,
    } as unknown as SessionInfo,
    agentCwd: root,
    target: "https://app.example",
  };
}

async function run(t: Tool, input: Record<string, unknown>) {
  return (await t.execute?.(
    { toolCallDescription: "test", ...input },
    { toolCallId: "tc", messages: [] },
  )) as Record<string, unknown>;
}

const evidence = [
  { source: "source", detail: "compose", ref: "docker-compose.yml" },
];
const app = (name: string, extra: Record<string, unknown> = {}) => ({
  name,
  kind: "application",
  boundary: "Private",
  exposure: "public",
  endpoints: ["https://app.example"],
  atStake: "Customer orders.",
  trustAssumptions: [],
  evidence,
  ...extra,
});
const db = {
  name: "Postgres",
  kind: "database",
  boundary: "Private",
  exposure: "private",
  atStake: "All rows.",
  trustAssumptions: ["Callers know the password."],
  evidence,
};

async function baseline(ctx: ToolContext) {
  await run(documentBoundary(ctx), {
    name: "Private",
    kind: "subnet",
    evidence,
  });
  await run(documentComponent(ctx), app("Shop API"));
  await run(documentComponent(ctx), db);
  await run(documentFlow(ctx), {
    from: "Shop API",
    to: "Postgres",
    label: "SQL",
    evidence,
  });
  await run(documentControl(ctx), {
    name: "DB password",
    kind: "secret-management",
    appliesTo: ["Postgres"],
    protects: "Password auth.",
    gaps: "Committed in compose.",
    evidence,
  });
}

/** Start an update session seeded from `base`. */
function update(base: ToolContext): ToolContext {
  const ctx = makeCtx("ses_update");
  seedFromBaseline(ctx.session.rootPath, base.session.rootPath);
  return ctx;
}

describe("record identity", () => {
  it("keeps a record's id when it is documented again under the same name", async () => {
    const ctx = makeCtx();
    await baseline(ctx);
    const before = loadTopology(ctx.session.rootPath).components.find(
      (c) => c.name === "Shop API",
    )?.id;
    await run(documentComponent(ctx), app("Shop API", { tech: "Flask" }));
    const after = loadTopology(ctx.session.rootPath).components.filter(
      (c) => c.name === "Shop API",
    );
    expect(after).toHaveLength(1);
    expect(after[0].id).toBe(before);
    expect(after[0].tech).toBe("Flask");
  });

  it("accepts the 'other' kind and a free-text subtype, and updates the subtype", async () => {
    const ctx = makeCtx();
    await baseline(ctx);
    const documented = await run(documentComponent(ctx), {
      ...db,
      name: "Binder",
      kind: "other",
      subtype: "document finisher",
    });
    expect(documented.success).toBe(true);
    const updated = await run(updateRecord(ctx), {
      kind: "component",
      name: "Binder",
      changes: { subtype: "archive packager" },
      evidence,
    });
    expect(updated.success).toBe(true);
    const binder = loadTopology(ctx.session.rootPath).components.find(
      (c) => c.name === "Binder",
    );
    expect(binder).toMatchObject({
      kind: "other",
      subtype: "archive packager",
    });
    expect(componentRecordSchema.safeParse(binder).success).toBe(true);
  });

  it("renames in place: same id, and flows and controls follow the new name", async () => {
    const ctx = makeCtx();
    await baseline(ctx);
    const id = loadTopology(ctx.session.rootPath).components.find(
      (c) => c.name === "Postgres",
    )?.id;
    const result = await run(documentComponent(ctx), {
      ...db,
      name: "Orders DB",
      renameFrom: "Postgres",
    });
    expect(result.success).toBe(true);
    const t = loadTopology(ctx.session.rootPath);
    expect(t.components.map((c) => c.name).sort()).toEqual([
      "Orders DB",
      "Shop API",
    ]);
    expect(t.components.find((c) => c.name === "Orders DB")?.id).toBe(id);
    const diagram = readDocumentedTopology(ctx.session.rootPath);
    expect(diagram.flows).toEqual([
      { from: "Shop API", to: "Orders DB", label: "SQL" },
    ]);
    expect(diagram.controls?.[0]?.appliesTo).toEqual(["Orders DB"]);
    expect(reviewTopologyRecords(ctx).map((i) => i.check)).not.toContain(
      "unconnected",
    );
  });

  it("refuses a rename onto a name another record holds, or from an unknown name", async () => {
    const ctx = makeCtx();
    await baseline(ctx);
    expect(
      await run(documentComponent(ctx), {
        ...db,
        name: "Shop API",
        renameFrom: "Postgres",
      }),
    ).toMatchObject({
      success: false,
      error: "name_taken",
    });
    expect(
      await run(documentComponent(ctx), {
        ...db,
        name: "X",
        renameFrom: "Redis",
      }),
    ).toMatchObject({
      success: false,
      error: "unknown_component",
    });
  });

  it("documenting a flow again with the same endpoints and label updates it rather than adding one", async () => {
    const ctx = makeCtx();
    await baseline(ctx);
    await run(documentFlow(ctx), {
      from: "shop api",
      to: "postgres",
      label: "sql",
      evidence,
    });
    expect(loadTopology(ctx.session.rootPath).flows).toHaveLength(1);
  });

  it("gives records written before ids a stable id from their name, and reuses it", async () => {
    const ctx = makeCtx();
    const dir = join(ctx.session.rootPath, "topology");
    mkdirSync(dir, { recursive: true });
    const legacy = (file: string, record: Record<string, unknown>) =>
      writeFileSync(
        join(dir, file),
        JSON.stringify({ ...record, recordedAt: "2026-01-01T00:00:00.000Z" }),
      );
    legacy("boundary_private_old.json", {
      name: "Private",
      kind: "subnet",
      evidence,
    });
    legacy("component_shop_api_old.json", app("Shop API"));
    legacy("component_postgres_old.json", db);
    legacy("flow_old.json", {
      from: "Shop API",
      to: "Postgres",
      label: "SQL",
      evidence,
    });
    expect(
      loadTopology(ctx.session.rootPath)
        .components.map((c) => c.id)
        .sort(),
    ).toEqual(["component:postgres", "component:shop api"]);
    await run(documentComponent(ctx), app("Shop API", { tech: "Flask" }));
    await run(documentFlow(ctx), {
      from: "Shop API",
      to: "Postgres",
      label: "SQL",
      evidence,
    });
    const t = loadTopology(ctx.session.rootPath);
    expect(t.components.find((c) => c.name === "Shop API")?.id).toBe(
      "component:shop api",
    );
    expect(t.flows).toHaveLength(1);
  });
});

describe("writeRecord", () => {
  it("writes and reads back a record whose key is past the 255-byte name limit", () => {
    const root = mkdtempSync(join(tmpdir(), "apex-records-long-"));
    const title = "attacker replays a signed request ".repeat(10);
    writeRecord(root, "ses_long", "threat", `threat:api|${title}`, {
      id: "thr_long",
      title,
    });
    const stored = readRecordFiles(root);
    expect(stored).toMatchObject([
      { kind: "threat", record: { id: "thr_long" } },
    ]);
    expect(stored.every((s) => Buffer.byteLength(s.file) <= 255)).toBe(true);
  });

  it("keeps two long keys sharing a prefix apart when written in the same millisecond", () => {
    const root = mkdtempSync(join(tmpdir(), "apex-records-long-"));
    const prefix = "attacker replays a signed request ".repeat(10);
    vi.useFakeTimers({ now: new Date("2026-01-01T00:00:00Z") });
    try {
      writeRecord(root, "ses_long", "threat", `threat:api|${prefix}a`, {
        id: "thr_a",
      });
      writeRecord(root, "ses_long", "threat", `threat:api|${prefix}b`, {
        id: "thr_b",
      });
    } finally {
      vi.useRealTimers();
    }
    expect(
      readRecordFiles(root)
        .map((s) => s.record.id)
        .sort(),
    ).toEqual(["thr_a", "thr_b"]);
  });
});

describe("retire_record", () => {
  it("removes a component from the active map and flags what still points at it", async () => {
    const ctx = makeCtx();
    await baseline(ctx);
    const result = await run(retireRecord(ctx), {
      kind: "component",
      name: "Postgres",
      reason: "Removed from docker-compose.yml in abc123.",
      evidence,
    });
    expect(result.success).toBe(true);
    const t = loadTopology(ctx.session.rootPath);
    expect(t.components.map((c) => c.name)).toEqual(["Shop API"]);
    expect(t.retired.map((r) => [r.kind, r.record.name])).toEqual([
      ["component", "Postgres"],
    ]);
    const flagged = reviewTopologyRecords(ctx).filter(
      (i) => i.check === "references-retired",
    );
    expect(flagged.map((i) => i.subject).sort()).toEqual([
      "DB password",
      "Shop API → Postgres (SQL)",
    ]);
  });

  it("retires a flow by its endpoints and label", async () => {
    const ctx = makeCtx();
    await baseline(ctx);
    await run(retireRecord(ctx), {
      kind: "flow",
      from: "Shop API",
      to: "Postgres",
      label: "SQL",
      reason: "Gone.",
      evidence,
    });
    expect(loadTopology(ctx.session.rootPath).flows).toEqual([]);
  });

  it("fails on a record that does not exist", async () => {
    const ctx = makeCtx();
    await baseline(ctx);
    expect(
      await run(retireRecord(ctx), {
        kind: "component",
        name: "Redis",
        reason: "x",
        evidence,
      }),
    ).toMatchObject({
      success: false,
      error: "unknown_component",
    });
  });
});

describe("record files held outside the session", () => {
  it("resolve the same topology in any order as the session's own files", async () => {
    const ctx = makeCtx();
    await baseline(ctx);
    await run(documentComponent(ctx), {
      ...app("Storefront API"),
      renameFrom: "Shop API",
    });
    const files = readRecordFiles(ctx.session.rootPath);
    expect(resolveTopology([...files].reverse())).toEqual(
      loadTopology(ctx.session.rootPath),
    );
  });

  it("write back into a session without overwriting what is there, and refuse unsafe names", async () => {
    const source = makeCtx();
    await baseline(source);
    const files = readRecordFiles(source.session.rootPath);
    const target = makeCtx("ses_recovered");
    expect(writeRecordFiles(target.session.rootPath, files)).toBe(files.length);
    expect(writeRecordFiles(target.session.rootPath, files)).toBe(0);
    expect(loadTopology(target.session.rootPath)).toEqual(
      loadTopology(source.session.rootPath),
    );
    const [first] = files;
    expect(() =>
      writeRecordFiles(target.session.rootPath, [
        { ...first!, file: "../component_x_1.json" },
      ]),
    ).toThrow("unsafe record file name");
  });
});

describe("asserted and excluded records", () => {
  const assertedBy = { type: "user", id: "u1", name: "Ada" };
  const mark = (ctx: ToolContext, name: string, extra: object) => {
    const rec = readRecordFiles(ctx.session.rootPath)
      .filter((r) => r.record.name === name)
      .at(-1) as NonNullable<ReturnType<typeof readRecordFiles>[number]>;
    writeRecord(ctx.session.rootPath, ctx.session.id, rec.kind, name, {
      ...rec.record,
      ...extra,
    });
  };

  it("carries excluded records into a seeded session, out of the map, and refuses to re-add them", async () => {
    const base = makeCtx();
    await baseline(base);
    mark(base, "Postgres", { status: "excluded" });
    const next = update(base);
    const t = loadTopology(next.session.rootPath);
    expect(t.components.map((c) => c.name)).toEqual(["Shop API"]);
    expect(t.excluded?.map((e) => e.record.name)).toEqual(["Postgres"]);
    const again = await run(documentComponent(next), db);
    expect(again.error).toBe("excluded");
  });

  it("keeps assertedBy and the asserted evidence when the agent documents a record again", async () => {
    const ctx = makeCtx();
    await baseline(ctx);
    mark(ctx, "Shop API", {
      assertedBy,
      evidence: [{ source: "asserted", detail: "Told by Ada" }],
    });
    await run(documentComponent(ctx), app("Shop API", { tech: "Flask" }));
    const rec = loadTopology(ctx.session.rootPath).components.find(
      (c) => c.name === "Shop API",
    );
    expect(rec?.assertedBy).toEqual(assertedBy);
    expect(
      (rec?.evidence as { source: string }[]).map((e) => e.source),
    ).toEqual(["asserted", "source"]);
  });

  const flow = {
    from: "Shop API",
    to: "Postgres",
    label: "SQL",
    evidence,
  };
  const threat = {
    component: "Postgres",
    title: "Read every order",
    category: "information-disclosure",
    entryPoint: "POST /orders",
    scenario: "Anyone reads orders.",
    attackSteps: ["Send request", "Read response"],
    preconditions: [],
    impact: "All orders.",
    severity: "high",
    likelihood: "medium",
    likelihoodRationale: "Public.",
    controls: [],
    verification: "Request returns rows.",
    evidence,
  };

  it("refuses a record that looks like an excluded one, and lists excluded records for workers", async () => {
    const base = makeCtx();
    await baseline(base);
    await run(documentComponent(base), {
      ...db,
      endpoints: ["db.internal:5432"],
    });
    mark(base, "Postgres", { status: "excluded" });
    const next = update(base);
    const again = await run(documentComponent(next), {
      ...db,
      name: "PostgreSQL",
      endpoints: ["db.internal:5432"],
    });
    expect(again.error).toBe("excluded");
    expect(describeMapForWorker(next.session.rootPath)).toMatch(
      /Postgres.*excluded/,
    );
  });

  it("does not let distinctFrom or a rename re-add a lookalike of an excluded record", async () => {
    const base = makeCtx();
    await baseline(base);
    await run(documentComponent(base), {
      ...db,
      endpoints: ["db.internal:5432"],
    });
    mark(base, "Postgres", { status: "excluded" });
    const lookalike = {
      ...db,
      name: "PostgreSQL",
      endpoints: ["db.internal:5432"],
    };
    const bypass = update(base);
    const viaDistinct = await run(documentComponent(bypass), {
      ...lookalike,
      distinctFrom: ["Postgres"],
    });
    expect(viaDistinct.error).toBe("excluded");
    const renamed = update(base);
    const viaRename = await run(documentComponent(renamed), {
      ...lookalike,
      name: "PostgreSQL",
      renameFrom: "Shop API",
    });
    expect(viaRename.error).toBe("excluded");
    for (const ctx of [bypass, renamed])
      expect(
        loadTopology(ctx.session.rootPath).components.map((c) => c.name),
      ).not.toContain("PostgreSQL");
  });

  it("still renames or updates a record that already shared an endpoint with an excluded one it is distinct from", async () => {
    const base = makeCtx();
    await baseline(base);
    await run(documentComponent(base), {
      ...db,
      endpoints: ["db.internal:5432"],
    });
    await run(documentComponent(base), {
      ...db,
      name: "Replica",
      endpoints: ["db.internal:5432"],
      distinctFrom: ["Postgres"],
    });
    mark(base, "Postgres", { status: "excluded" });
    const next = update(base);
    const res = await run(documentComponent(next), {
      ...db,
      name: "Read Replica",
      renameFrom: "Replica",
      endpoints: ["db.internal:5432"],
    });
    expect(res.success).toBe(true);
    const edited = await run(documentComponent(next), {
      ...db,
      name: "Read Replica",
      endpoints: ["db.internal:5432"],
      tech: "Postgres 16",
    });
    expect(edited.success).toBe(true);
  });

  it("refuses an update that gives an existing component an excluded record's endpoint", async () => {
    const base = makeCtx();
    await baseline(base);
    await run(documentComponent(base), {
      ...db,
      endpoints: ["db.internal:5432"],
    });
    await run(documentComponent(base), {
      ...db,
      name: "Analytics Store",
      endpoints: ["analytics.internal:5432"],
    });
    mark(base, "Postgres", { status: "excluded" });
    const next = update(base);
    const result = await run(documentComponent(next), {
      ...db,
      name: "Analytics Store",
      endpoints: ["db.internal:5432"],
    });
    expect(result.error).toBe("excluded");
    const stored = loadTopology(next.session.rootPath).components.find(
      (c) => c.name === "Analytics Store",
    );
    expect(stored?.endpoints).toEqual(["analytics.internal:5432"]);
  });

  it("refuses update_record giving an existing component an excluded record's endpoint", async () => {
    const base = makeCtx();
    await baseline(base);
    await run(documentComponent(base), {
      ...db,
      endpoints: ["db.internal:5432"],
    });
    await run(documentComponent(base), {
      ...db,
      name: "Analytics Store",
      endpoints: ["analytics.internal:5432"],
    });
    mark(base, "Postgres", { status: "excluded" });
    const next = update(base);
    const change = (endpoints: string[]) =>
      run(updateRecord(next), {
        kind: "component",
        name: "Analytics Store",
        changes: { endpoints },
        evidence,
      });
    expect((await change(["db.internal:5432"])).error).toBe("excluded");
    expect((await change(["analytics.internal:6543"])).success).toBe(true);
  });

  it("refuses a rename that gives a boundary an excluded account's id", async () => {
    const base = makeCtx();
    await baseline(base);
    const account = (name: string, description?: string) => ({
      name,
      kind: "cloud-account",
      provider: "aws",
      description,
      evidence,
    });
    await run(
      documentBoundary(base),
      account("Acme account", "Account 111122223333"),
    );
    await run(documentBoundary(base), account("Beta tenant"));
    mark(base, "Acme account", { status: "excluded" });
    const next = update(base);
    const result = await run(documentBoundary(next), {
      ...account("Beta prod", "Account 111122223333"),
      renameFrom: "Beta tenant",
    });
    expect(result.error).toBe("excluded");
  });

  it("keeps a record a pentest agent asserted when recon documents it again", async () => {
    const ctx = makeCtx();
    await baseline(ctx);
    const byPentest = {
      type: "agent",
      id: "scan_1",
      name: "Pentest on Shop API",
    } as const;
    expect(assertedBySchema.parse(byPentest)).toEqual(byPentest);
    mark(ctx, "Shop API", {
      assertedBy: byPentest,
      evidence: [{ source: "asserted", detail: "Seen during the pentest" }],
    });
    await run(documentComponent(ctx), app("Shop API", { tech: "Flask" }));
    const rec = loadTopology(ctx.session.rootPath).components.find(
      (c) => c.name === "Shop API",
    );
    expect(rec?.assertedBy).toEqual(byPentest);
  });

  it("keeps assertedBy and asserted evidence on flows and threats documented again", async () => {
    const ctx = makeCtx();
    vi.useFakeTimers({
      now: new Date("2026-01-01T00:00:00Z"),
      toFake: ["Date"],
    });
    try {
      await baseline(ctx);
      await run(documentThreat(ctx), threat);
      const t = readRecordFiles(ctx.session.rootPath);
      const f = t.find((r) => r.kind === "flow") as (typeof t)[number];
      const th = t.find((r) => r.kind === "threat") as (typeof t)[number];
      vi.setSystemTime(Date.now() + 1);
      for (const r of [f, th])
        writeRecord(ctx.session.rootPath, ctx.session.id, r.kind, r.file, {
          ...r.record,
          assertedBy,
          evidence: [{ source: "asserted", detail: "Told by Ada" }],
        });
      vi.setSystemTime(Date.now() + 1);
      await run(documentFlow(ctx), flow);
      await run(documentThreat(ctx), threat);
    } finally {
      vi.useRealTimers();
    }
    const now = loadTopology(ctx.session.rootPath);
    for (const r of [now.flows[0], now.threats[0]]) {
      expect(r.assertedBy).toEqual(assertedBy);
      expect((r.evidence as { source: string }[]).map((e) => e.source)).toEqual(
        ["asserted", "source"],
      );
    }
  });

  it("keeps recorded conflicts when an asserted record is renamed", async () => {
    const ctx = makeCtx();
    await baseline(ctx);
    await run(updateRecord(ctx), {
      kind: "component",
      name: "Shop API",
      changes: { conflicts: ["Asserted private; answers publicly."] },
      evidence,
    });
    await run(documentComponent(ctx), {
      ...app("Shop API v2"),
      renameFrom: "Shop API",
    });
    const rec = loadTopology(ctx.session.rootPath).components.find(
      (c) => c.name === "Shop API v2",
    );
    expect(rec?.conflicts).toHaveLength(1);
  });

  it("refuses to document an excluded flow or threat again", async () => {
    const ctx = makeCtx();
    await baseline(ctx);
    await run(documentThreat(ctx), threat);
    // Later versions sort after earlier ones only when written in a later millisecond.
    await new Promise((resolve) => setTimeout(resolve, 5));
    for (const kind of ["flow", "threat"] as const) {
      const r = readRecordFiles(ctx.session.rootPath).find(
        (x) => x.kind === kind,
      ) as ReturnType<typeof readRecordFiles>[number];
      writeRecord(ctx.session.rootPath, ctx.session.id, kind, r.file, {
        ...r.record,
        status: "excluded",
      });
    }
    expect((await run(documentFlow(ctx), flow)).error).toBe("excluded");
    expect((await run(documentThreat(ctx), threat)).error).toBe("excluded");
    expect(loadTopology(ctx.session.rootPath).flows).toEqual([]);
  });

  it("keeps an excluded target in the control's stored ids across an unrelated edit", async () => {
    const base = makeCtx();
    await baseline(base);
    mark(base, "Postgres", { status: "excluded" });
    const next = update(base);
    await run(updateRecord(next), {
      kind: "control",
      name: "DB password",
      changes: { gaps: "Rotated." },
      evidence,
    });
    const stored = readRecordFiles(next.session.rootPath)
      .filter((r) => r.record.name === "DB password")
      .at(-1);
    expect(stored?.record.appliesToIds).toHaveLength(1);
  });

  it("drops what points at an excluded component from the map and the diagram", async () => {
    const base = makeCtx();
    await baseline(base);
    await run(documentThreat(base), threat);
    mark(base, "Postgres", { status: "excluded" });
    const next = update(base);
    const t = loadTopology(next.session.rootPath);
    expect(t.flows).toEqual([]);
    expect(t.threats).toEqual([]);
    const diagram = readDocumentedTopology(next.session.rootPath);
    expect(diagram.controls?.map((c) => c.appliesTo)).toEqual([[]]);
    expect(diagram.flows).toEqual([]);
    expect(JSON.stringify(diagram)).not.toContain("Postgres");
  });

  it("keeps an asserted value when the agent documents the record again with a different one, and records the conflict", async () => {
    const ctx = makeCtx();
    await baseline(ctx);
    mark(ctx, "Shop API", {
      assertedBy,
      exposure: "private",
      tech: "Django",
      evidence: [{ source: "asserted", detail: "Told by Ada" }],
    });
    await run(
      documentComponent(ctx),
      app("Shop API", {
        exposure: "public",
        tech: "Flask",
        description: "New",
      }),
    );
    const rec = loadTopology(ctx.session.rootPath).components.find(
      (c) => c.name === "Shop API",
    );
    expect(rec?.exposure).toBe("private");
    expect(rec?.tech).toBe("Django");
    expect(rec?.description).toBe("New");
    expect(rec?.conflicts).toHaveLength(2);
    expect(String(rec?.conflicts)).toContain("exposure");
  });

  it("cannot change an asserted field through update_record", async () => {
    const ctx = makeCtx();
    await baseline(ctx);
    mark(ctx, "Shop API", { assertedBy, tech: "Django" });
    await run(updateRecord(ctx), {
      kind: "component",
      name: "Shop API",
      changes: { tech: "Flask", description: "Refined" },
      evidence,
    });
    const rec = loadTopology(ctx.session.rootPath).components.find(
      (c) => c.name === "Shop API",
    );
    expect(rec?.tech).toBe("Django");
    expect(rec?.description).toBe("Refined");
    expect(String(rec?.conflicts)).toContain("tech");
  });

  it("refuses to retire an asserted record and records the attempt as a conflict", async () => {
    const ctx = makeCtx();
    await baseline(ctx);
    mark(ctx, "Shop API", { assertedBy });
    const result = await run(retireRecord(ctx), {
      kind: "component",
      name: "Shop API",
      reason: "No longer resolves",
      evidence,
    });
    expect(result.success).toBe(false);
    const rec = loadTopology(ctx.session.rootPath).components.find(
      (c) => c.name === "Shop API",
    );
    expect(rec).toBeDefined();
    expect(String(rec?.conflicts)).toContain(
      "recon would retire: No longer resolves",
    );
  });

  it("refuses to merge an asserted record away and records the attempt as a conflict", async () => {
    const ctx = makeCtx();
    await baseline(ctx);
    mark(ctx, "Postgres", { assertedBy });
    const result = await run(mergeRecords(ctx), {
      kind: "component",
      keep: "Shop API",
      duplicate: "Postgres",
    });
    expect(result.success).toBe(false);
    const t = loadTopology(ctx.session.rootPath);
    const pg = t.components.find((c) => c.name === "Postgres");
    expect(pg).toBeDefined();
    expect(String(pg?.conflicts)).toContain(
      'recon would merge into "Shop API"',
    );
    expect(t.flows).toHaveLength(1);
  });

  it("keeps the conflict the agent records alongside the earlier ones and the ones found in code", async () => {
    const ctx = makeCtx();
    await baseline(ctx);
    mark(ctx, "Shop API", {
      assertedBy,
      tech: "Django",
      conflicts: ["Earlier conflict."],
    });
    await run(updateRecord(ctx), {
      kind: "component",
      name: "Shop API",
      changes: { tech: "Flask", conflicts: ["Agent's own conflict."] },
      evidence,
    });
    const rec = loadTopology(ctx.session.rootPath).components.find(
      (c) => c.name === "Shop API",
    );
    const text = (rec?.conflicts as string[]).join("\n");
    expect(text).toContain("Earlier conflict.");
    expect(text).toContain("Agent's own conflict.");
    expect(text).toContain("tech: asserted");
  });

  it("merges a control whose targets include an excluded record without losing the pairing", async () => {
    const base = makeCtx();
    await baseline(base);
    await run(
      documentComponent(base),
      app("Shop Admin", { endpoints: ["https://admin.example"] }),
    );
    await run(documentControl(base), {
      name: "Shared limit",
      kind: "rate-limit",
      appliesTo: ["Postgres", "Shop Admin", "Shop API"],
      protects: "Abuse.",
      evidence,
    });
    mark(base, "Postgres", { status: "excluded" });
    const next = update(base);
    const merged = await run(mergeRecords(next), {
      kind: "component",
      keep: "Shop API",
      duplicate: "Shop Admin",
    });
    expect(merged).toMatchObject({ success: true });
    const stored = readRecordFiles(next.session.rootPath)
      .filter((r) => r.record.name === "Shared limit")
      .at(-1)?.record as Record<string, unknown[]>;
    const ids = loadTopology(next.session.rootPath);
    const pg = readRecordFiles(next.session.rootPath).find(
      (r) => r.record.name === "Postgres",
    )?.record.id;
    expect(stored.appliesToIds).toHaveLength(2);
    expect(stored.appliesToIds).toContain(pg);
    expect(stored.appliesTo).toEqual(["Postgres", "Shop API"]);
    expect(ids.controls).toHaveLength(2);
  });

  it("lets the agent keep updating a field it added to an asserted record", async () => {
    const ctx = makeCtx();
    await baseline(ctx);
    mark(ctx, "Shop API", { assertedBy });
    const setTech = (tech: string) =>
      run(updateRecord(ctx), {
        kind: "component",
        name: "Shop API",
        changes: { tech },
        evidence,
      });
    await setTech("Flask");
    await setTech("FastAPI");
    const rec = loadTopology(ctx.session.rootPath).components.find(
      (c) => c.name === "Shop API",
    );
    expect(rec?.tech).toBe("FastAPI");
    expect(rec?.conflicts).toBeUndefined();
  });

  it("does not call a reordered endpoint list a disagreement", async () => {
    const ctx = makeCtx();
    await baseline(ctx);
    mark(ctx, "Shop API", {
      assertedBy,
      endpoints: ["https://a.example", "https://b.example"],
    });
    await run(
      documentComponent(ctx),
      app("Shop API", {
        endpoints: ["https://b.example", "https://a.example"],
      }),
    );
    const rec = loadTopology(ctx.session.rootPath).components.find(
      (c) => c.name === "Shop API",
    );
    expect(rec?.conflicts).toBeUndefined();
  });

  it("does not block a distinct cloud account because an excluded one has no account id", async () => {
    const base = makeCtx();
    await baseline(base);
    const account = (name: string) => ({
      name,
      kind: "cloud-account",
      provider: "aws",
      evidence,
    });
    await run(documentBoundary(base), account("Acme account"));
    mark(base, "Acme account", { status: "excluded" });
    const next = update(base);
    const result = await run(documentBoundary(next), account("Beta tenant"));
    expect(result.success).toBe(true);
  });

  it("keeps a control's link to an active target that shares an excluded record's name", async () => {
    const ctx = makeCtx();
    await baseline(ctx);
    const t = loadTopology(ctx.session.rootPath);
    const shop = t.components.find((c) => c.name === "Shop API")?.id;
    writeRecord(ctx.session.rootPath, ctx.session.id, "boundary", "Shop API", {
      id: "bnd_gone",
      name: "Shop API",
      kind: "edge-network",
      status: "excluded",
      evidence,
    });
    writeRecord(ctx.session.rootPath, ctx.session.id, "control", "Mixed", {
      id: "ctl_mixed",
      name: "Mixed",
      kind: "rate-limit",
      appliesTo: ["Shop API", "Shop API"],
      appliesToIds: [shop, "bnd_gone"],
      protects: "Abuse.",
      evidence,
    });
    const diagram = readDocumentedTopology(ctx.session.rootPath);
    const mixed = diagram.controls?.find((c) => c.name === "Mixed");
    expect(mixed?.appliesTo).toEqual(["Shop API"]);
  });

  it("flags a different custom endpoint scheme as a conflict and keeps the asserted one", async () => {
    const ctx = makeCtx();
    await baseline(ctx);
    mark(ctx, "Shop API", { assertedBy, endpoints: ["shop://pay"] });
    await run(
      documentComponent(ctx),
      app("Shop API", { endpoints: ["shop-beta://pay"] }),
    );
    const rec = loadTopology(ctx.session.rootPath).components.find(
      (c) => c.name === "Shop API",
    );
    expect(rec?.endpoints).toEqual(["shop://pay"]);
    expect(String(rec?.conflicts)).toContain("endpoints");
  });

  it("keeps a field the agent added when it documents the record again without it, and accepts an explicit empty list", async () => {
    const ctx = makeCtx();
    await baseline(ctx);
    mark(ctx, "Shop API", { assertedBy });
    await run(
      documentComponent(ctx),
      app("Shop API", { tech: "Flask", members: ["a"] }),
    );
    await run(documentComponent(ctx), app("Shop API"));
    const find = () =>
      loadTopology(ctx.session.rootPath).components.find(
        (c) => c.name === "Shop API",
      );
    expect(find()?.tech).toBe("Flask");
    await run(documentComponent(ctx), app("Shop API", { members: [] }));
    expect(find()?.members).toEqual([]);
    expect(find()?.tech).toBe("Flask");
  });

  it("lets the agent clear a dependency list it added, and keeps ids in step with a reverted name list", async () => {
    const ctx = makeCtx();
    await baseline(ctx);
    mark(ctx, "Postgres", { assertedBy });
    const find = () =>
      loadTopology(ctx.session.rootPath).components.find(
        (c) => c.name === "Postgres",
      );
    await run(documentComponent(ctx), { ...db, usedBy: ["Shop API"] });
    expect(find()?.usedBy).toEqual(["Shop API"]);
    await run(documentComponent(ctx), { ...db, usedBy: [] });
    expect(find()?.usedBy).toEqual([]);

    mark(ctx, "Postgres", {
      assertedBy,
      usedBy: [],
      usedByIds: undefined,
      agentFields: [],
    });
    await run(documentComponent(ctx), { ...db, usedBy: ["Shop API"] });
    expect(find()?.usedBy).toEqual([]);
  });

  it("keeps the resolved parent id when only the spelling of an asserted parent differs", async () => {
    const ctx = makeCtx();
    await baseline(ctx);
    await run(documentBoundary(ctx), {
      name: "Prod VPC",
      kind: "vpc",
      evidence,
    });
    writeRecord(
      ctx.session.rootPath,
      ctx.session.id,
      "boundary",
      "Edge subnet",
      {
        id: "bnd_edge",
        name: "Edge subnet",
        kind: "subnet",
        parent: "prod vpc",
        assertedBy,
        evidence: [{ source: "asserted", detail: "Told by Ada" }],
      },
    );
    await run(documentBoundary(ctx), {
      name: "Edge subnet",
      kind: "subnet",
      parent: "Prod VPC",
      evidence,
    });
    await run(documentBoundary(ctx), {
      name: "Production VPC",
      kind: "vpc",
      renameFrom: "Prod VPC",
      evidence,
    });
    const rec = loadTopology(ctx.session.rootPath).boundaries.find(
      (b) => b.name === "Edge subnet",
    );
    expect(rec?.parent).toBe("Production VPC");
    expect(rec?.conflicts).toBeUndefined();
  });

  it("records a conflict without changing the asserted claim", async () => {
    const ctx = makeCtx();
    await baseline(ctx);
    await run(updateRecord(ctx), {
      kind: "component",
      name: "Shop API",
      changes: {
        conflicts: ["Asserted private; answers on the public internet."],
      },
      evidence,
    });
    const rec = loadTopology(ctx.session.rootPath).components.find(
      (c) => c.name === "Shop API",
    );
    expect(rec?.conflicts).toHaveLength(1);
    expect(rec?.exposure).toBe("public");
  });
});

describe("record schemas", () => {
  it("accept the records the document tools write", async () => {
    const ctx = makeCtx();
    await baseline(ctx);
    const t = loadTopology(ctx.session.rootPath);
    for (const c of t.components)
      expect(componentRecordSchema.safeParse(c).success).toBe(true);
    for (const c of t.controls)
      expect(controlRecordSchema.safeParse(c).success).toBe(true);
  });

  it("takes an artifact reference on a client component", () => {
    const ref = (platform: string) =>
      componentRecordSchema.shape.artifact.safeParse({
        id: "art_1",
        platform,
      }).success;
    expect(ref("android")).toBe(true);
    expect(ref("windows")).toBe(false);
  });

  it("reject an unknown evidence source", () => {
    expect(
      componentRecordSchema.safeParse({
        evidence: [{ source: "guess", detail: "x" }],
      }).success,
    ).toBe(false);
  });
});

describe("client artifact references", () => {
  const input = (id: string) => ({
    ...app("Shop iOS"),
    kind: "client",
    artifact: { id },
  });

  it("accepts only the ids of this run's client artifacts", async () => {
    const ctx = makeCtx();
    await baseline(ctx);
    writeClientArtifacts(ctx.session.rootPath, [
      { id: "art_1", name: "Shop", platform: "ios" },
    ]);
    const schema = documentComponent(ctx).inputSchema as {
      safeParse(v: unknown): { success: boolean };
    };
    const parse = (id: string) =>
      schema.safeParse({
        ...input(id),
        toolCallDescription: "t",
        evidence,
      }).success;
    expect(parse("art_1")).toBe(true);
    expect(parse("Shop")).toBe(false);
  });

  it("keeps the reference when the component is documented again without it", async () => {
    const ctx = makeCtx();
    await baseline(ctx);
    await run(documentComponent(ctx), input("art_1"));
    await run(documentComponent(ctx), app("Shop iOS"));
    const rec = loadTopology(ctx.session.rootPath).components.find(
      (c) => c.name === "Shop iOS",
    );
    expect(rec?.artifact).toEqual({ id: "art_1" });
  });
});

describe("client artifact link across a rename", () => {
  it("survives a rename of a baseline-seeded client that omits the field", async () => {
    const base = makeCtx();
    await baseline(base);
    await run(documentComponent(base), {
      ...app("Shop Android"),
      kind: "client",
      artifact: { id: "art_1" },
    });
    const next = update(base);
    await run(documentComponent(next), {
      ...app("Shop Mobile"),
      kind: "client",
      renameFrom: "Shop Android",
    });
    const rec = loadTopology(next.session.rootPath).components.find(
      (c) => c.name === "Shop Mobile",
    );
    expect(rec?.artifact).toEqual({ id: "art_1" });
  });
});

describe("seedFromBaseline", () => {
  it("copies the baseline's active records with their ids and leaves retired ones behind", async () => {
    const base = makeCtx();
    await baseline(base);
    await run(retireRecord(base), {
      kind: "control",
      name: "DB password",
      reason: "Moved to a secret store.",
      evidence,
    });
    const next = update(base);
    const seeded = loadTopology(next.session.rootPath);
    const original = loadTopology(base.session.rootPath);
    expect(seeded.components.map((c) => c.id).sort()).toEqual(
      original.components.map((c) => c.id).sort(),
    );
    expect(seeded.controls).toEqual([]);
    expect(seeded.retired).toEqual([]);
  });

  it("refuses to seed a session that already has records", async () => {
    const base = makeCtx();
    await baseline(base);
    expect(() =>
      seedFromBaseline(base.session.rootPath, base.session.rootPath),
    ).toThrow(/already holds records/);
  });
});

describe("update_record", () => {
  it("changes only the given fields, keeps the rest verbatim, and appends the evidence", async () => {
    const ctx = makeCtx();
    await baseline(ctx);
    const before = loadTopology(ctx.session.rootPath).components.find(
      (c) => c.name === "Shop API",
    );
    const result = await run(updateRecord(ctx), {
      kind: "component",
      name: "Shop API",
      changes: { exposure: "private" },
      evidence: [
        {
          source: "source",
          detail: "Port no longer published",
          ref: "docker-compose.yml",
        },
      ],
    });
    expect(result).toMatchObject({ success: true, changed: ["exposure"] });
    const after = loadTopology(ctx.session.rootPath).components.find(
      (c) => c.name === "Shop API",
    );
    expect(after?.exposure).toBe("private");
    expect(after?.atStake).toBe(before?.atStake);
    expect(after?.endpoints).toEqual(before?.endpoints);
    expect(after?.id).toBe(before?.id);
    expect(after?.evidence).toHaveLength(2);
  });

  it("resolves changed references by id, so a later rename still follows", async () => {
    const ctx = makeCtx();
    await baseline(ctx);
    await run(documentBoundary(ctx), {
      name: "Public",
      kind: "subnet",
      evidence,
    });
    await run(updateRecord(ctx), {
      kind: "component",
      name: "Shop API",
      changes: { boundary: "Public" },
      evidence,
    });
    await run(documentBoundary(ctx), {
      name: "DMZ",
      kind: "subnet",
      renameFrom: "Public",
      evidence,
    });
    expect(
      loadTopology(ctx.session.rootPath).components.find(
        (c) => c.name === "Shop API",
      )?.boundary,
    ).toBe("DMZ");
  });

  it("rejects a field the kind does not have, an unknown reference, and an empty change", async () => {
    const ctx = makeCtx();
    await baseline(ctx);
    expect(
      await run(updateRecord(ctx), {
        kind: "control",
        name: "DB password",
        changes: { endpoints: ["x"] },
        evidence,
      }),
    ).toMatchObject({ error: "invalid_field" });
    expect(
      await run(updateRecord(ctx), {
        kind: "control",
        name: "DB password",
        changes: { appliesTo: ["Redis"] },
        evidence,
      }),
    ).toMatchObject({ error: "unknown_layer" });
    expect(
      await run(updateRecord(ctx), {
        kind: "component",
        name: "Shop API",
        changes: {},
        evidence,
      }),
    ).toMatchObject({ error: "no_changes" });
  });
});

describe("diffTopology", () => {
  it("does not count reformatted endpoints as a change, but does count a different host", async () => {
    const base = makeCtx();
    await baseline(base);
    const next = update(base);
    await run(updateRecord(next), {
      kind: "component",
      name: "Shop API",
      changes: { endpoints: ["app.example:443/"] },
      evidence,
    });
    expect(
      diffTopology(base.session.rootPath, next.session.rootPath, "ses_update")
        .changed,
    ).toEqual([]);
    await run(updateRecord(next), {
      kind: "component",
      name: "Shop API",
      changes: { endpoints: ["https://api.example"] },
      evidence,
    });
    expect(
      diffTopology(
        base.session.rootPath,
        next.session.rootPath,
        "ses_update",
      ).changed.map((c) => Object.keys(c.fields)),
    ).toEqual([["endpoints"]]);
  });

  it("reports added, changed, retired, re-verified, and unverified records — and a rename as a change", async () => {
    const base = makeCtx();
    await baseline(base);
    await run(documentComponent(base), { ...db, name: "Redis", kind: "cache" });
    await run(documentFlow(base), {
      from: "Shop API",
      to: "Redis",
      label: "cache",
      evidence,
    });
    const next = update(base);

    await run(
      documentComponent(next),
      app("Shop API", {
        endpoints: ["https://app.example", "https://api.example"],
      }),
    );
    await run(documentComponent(next), {
      ...db,
      name: "Orders DB",
      renameFrom: "Postgres",
    });
    await run(documentFlow(next), {
      from: "Shop API",
      to: "Orders DB",
      label: "SQL",
      evidence,
    });
    await run(documentComponent(next), { ...db, name: "Jobs", kind: "queue" });
    await run(retireRecord(next), {
      kind: "flow",
      from: "Shop API",
      to: "Redis",
      label: "cache",
      reason: "Cache removed.",
      evidence,
    });
    await run(retireRecord(next), {
      kind: "component",
      name: "Redis",
      reason: "Cache removed.",
      evidence,
    });

    const change = diffTopology(
      base.session.rootPath,
      next.session.rootPath,
      "ses_update",
    );
    const names = (list: { kind: string; name: string }[]) =>
      list.map((c) => `${c.kind}:${c.name}`).sort();
    expect(names(change.added)).toEqual(["component:Jobs"]);
    expect(names(change.retired)).toEqual([
      "component:Redis",
      "flow:Shop API → Redis (cache)",
    ]);
    expect(change.retired.every((r) => r.reason === "Cache removed.")).toBe(
      true,
    );
    // The rename is one change, on the renamed record; the flow and control
    // that point at it still point at the same record.
    expect(
      change.changed.map((c) => [c.name, Object.keys(c.fields).sort()]).sort(),
    ).toEqual([
      ["Orders DB", ["name"]],
      ["Shop API", ["endpoints"]],
    ]);
    expect(names(change.reverified)).toEqual([
      "flow:Shop API → Orders DB (SQL)",
    ]);
    expect(names(change.unverified)).toEqual([
      "boundary:Private",
      "control:DB password",
    ]);
  });

  it("does not count the agent's distinctFrom bookkeeping as a change", async () => {
    const base = makeCtx();
    await baseline(base);
    const next = update(base);
    await run(documentComponent(next), { ...db, distinctFrom: ["Shop API"] });
    const change = diffTopology(
      base.session.rootPath,
      next.session.rootPath,
      "ses_update",
    );
    expect(change.changed).toEqual([]);
    expect(change.reverified.map((r) => r.name)).toEqual(["Postgres"]);
  });

  it("calls a record re-documented with no change re-verified, not changed", async () => {
    const base = makeCtx();
    await baseline(base);
    const next = update(base);
    await run(documentComponent(next), db);
    const change = diffTopology(
      base.session.rootPath,
      next.session.rootPath,
      "ses_update",
    );
    expect(change.changed).toEqual([]);
    expect(change.reverified.map((r) => r.name)).toEqual(["Postgres"]);
    expect(
      readdirSync(join(next.session.rootPath, "topology")).length,
    ).toBeGreaterThan(0);
  });
});
