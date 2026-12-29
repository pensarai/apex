import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Tool } from "ai";
import { describe, expect, it } from "vitest";
import { inProcessSubagentSpawner } from "../harness/subagentSpawner";
import type { SessionInfo } from "../session";
import {
  documentBoundary,
  documentComponent,
  documentControl,
  documentThreat,
  mergeRecords,
  RecordRejection,
  retireRecord,
  reviewTopology,
  reviewTopologyRecords,
  updateRecord,
} from "./documentTopology";
import {
  diffTopology,
  loadTopology,
  seedFromBaseline,
} from "./topologyRecords";
import type { ToolContext } from "./types";

function makeCtx(id = "ses_base"): ToolContext {
  const root = mkdtempSync(join(tmpdir(), "apex-threats-"));
  return {
    subagentSpawner: inProcessSubagentSpawner,
    session: {
      id,
      targets: ["https://pay.example"],
      rootPath: root,
    } as unknown as SessionInfo,
    agentCwd: root,
    target: "https://pay.example",
  };
}

async function run(t: Tool, input: Record<string, unknown>) {
  try {
    return (await t.execute?.(
      { toolCallDescription: "test", ...input },
      { toolCallId: "tc", messages: [] },
    )) as Record<string, unknown>;
  } catch (err) {
    if (err instanceof RecordRejection) return err.rejection;
    throw err;
  }
}

const evidence = [
  { source: "source", detail: "read", ref: "services/legacy.py" },
];
const component = (name: string, extra: Record<string, unknown> = {}) => ({
  name,
  kind: "application",
  boundary: "App zone",
  exposure: "public",
  endpoints: [`https://${name.toLowerCase().replace(/\W+/g, "-")}.pay.example`],
  atStake: "Accounts.",
  trustAssumptions: [],
  evidence,
  ...extra,
});
const idor = {
  component: "Legacy API",
  title: "Read any account by id",
  category: "information-disclosure",
  scenario:
    "An anonymous caller walks /v1/accounts/<id> through the gateway and reads every account.",
  preconditions: [],
  impact: "Every user's name, phone, and balance.",
  likelihood: "high",
  likelihoodRationale: "Public, unauthenticated, sequential ids.",
  controls: ["Legacy auth"],
  evidence,
};

async function seed(ctx: ToolContext) {
  await run(documentBoundary(ctx), {
    name: "App zone",
    kind: "subnet",
    evidence,
  });
  await run(documentComponent(ctx), component("Legacy API"));
  await run(
    documentComponent(ctx),
    component("Card vault", {
      kind: "saas",
      exposure: "private",
      endpoints: undefined,
    }),
  );
  await run(documentControl(ctx), {
    name: "Legacy auth",
    kind: "authentication",
    appliesTo: ["Legacy API"],
    protects: "Nothing.",
    gaps: "No auth.",
    evidence,
  });
}

describe("document_threat", () => {
  it("attaches a threat to its component and the controls it gets past, by id", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    expect((await run(documentThreat(ctx), idor)).success).toBe(true);
    const t = loadTopology(ctx.session.rootPath);
    const [threat] = t.threats;
    expect(threat).toMatchObject({
      component: "Legacy API",
      controls: ["Legacy auth"],
      likelihood: "high",
    });
    expect(threat?.componentId).toBe(
      t.components.find((c) => c.name === "Legacy API")?.id,
    );
    expect(threat?.controlIds).toEqual([t.controls[0]?.id]);
  });

  it("updates in place for the same title on the same component", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    await run(documentThreat(ctx), idor);
    await run(documentThreat(ctx), {
      ...idor,
      title: "read ANY account by id",
      likelihood: "medium",
    });
    const threats = loadTopology(ctx.session.rootPath).threats;
    expect(threats).toHaveLength(1);
    expect(threats[0]?.likelihood).toBe("medium");
  });

  it("refuses an unknown component or control", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    expect(
      await run(documentThreat(ctx), { ...idor, component: "Admin API" }),
    ).toMatchObject({ error: "unknown_component" });
    expect(
      await run(documentThreat(ctx), { ...idor, controls: ["WAF"] }),
    ).toMatchObject({ error: "unknown_control" });
  });

  it("follows its component through a rename", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    await run(documentThreat(ctx), idor);
    await run(
      documentComponent(ctx),
      component("Legacy API v1", { renameFrom: "Legacy API" }),
    );
    expect(loadTopology(ctx.session.rootPath).threats[0]?.component).toBe(
      "Legacy API v1",
    );
  });
});

describe("threats in update_record, retire_record, and merge_records", () => {
  it("updates only the given threat fields", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    await run(documentThreat(ctx), idor);
    const result = await run(updateRecord(ctx), {
      kind: "threat",
      component: "Legacy API",
      name: "Read any account by id",
      changes: { likelihood: "low", likelihoodRationale: "Now behind auth." },
      evidence,
    });
    expect(result).toMatchObject({
      success: true,
      changed: ["likelihood", "likelihoodRationale"],
    });
    const [threat] = loadTopology(ctx.session.rootPath).threats;
    expect(threat).toMatchObject({
      likelihood: "low",
      scenario: idor.scenario,
    });
  });

  it("finds a threat by id or by title alone, and says so when a retry changes nothing", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    const { id } = await run(documentThreat(ctx), idor);
    const changes = { likelihood: "low" };
    expect(
      await run(updateRecord(ctx), { kind: "threat", id, changes, evidence }),
    ).toMatchObject({ success: true, id, changed: ["likelihood"] });
    const before = loadTopology(ctx.session.rootPath).threats[0];
    const retry = await run(updateRecord(ctx), {
      kind: "threat",
      name: "Read any account by id",
      changes,
      evidence,
    });
    expect(retry).toMatchObject({ success: true, id, changed: [] });
    expect(retry.message).toContain("Already applied");
    expect(loadTopology(ctx.session.rootPath).threats[0]).toEqual(before);
  });

  it("lists each threat with its id when the one asked for is unknown", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    const { id } = await run(documentThreat(ctx), idor);
    const miss = await run(updateRecord(ctx), {
      kind: "threat",
      name: "Read any account",
      changes: { likelihood: "low" },
      evidence,
    });
    expect(miss.error).toBe("unknown_threat");
    expect(miss.message).toContain(`Read any account by id (${id})`);
  });

  it("fails the call when a write is refused", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    await expect(
      (updateRecord(ctx) as Tool).execute?.(
        {
          kind: "threat",
          id: "thr_missing",
          changes: { likelihood: "low" },
          evidence,
          toolCallDescription: "test",
        },
        { toolCallId: "tc", messages: [] },
      ),
    ).rejects.toThrow(/^unknown_threat: /);
  });

  it("keeps the session that first wrote a record when another edits it", async () => {
    const ctx = makeCtx("ses_author");
    await seed(ctx);
    const { id } = await run(documentThreat(ctx), idor);
    const editor = { ...ctx, session: { ...ctx.session, id: "ses_editor" } };
    await run(updateRecord(editor), {
      kind: "threat",
      id,
      changes: { likelihood: "low" },
      evidence,
    });
    expect(loadTopology(ctx.session.rootPath).threats[0]).toMatchObject({
      createdBy: "ses_author",
      sessionId: "ses_editor",
    });
  });

  it("retires a threat by component and title", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    await run(documentThreat(ctx), idor);
    await run(retireRecord(ctx), {
      kind: "threat",
      component: "Legacy API",
      name: "Read any account by id",
      reason: "v1 removed.",
      evidence,
    });
    const t = loadTopology(ctx.session.rootPath);
    expect(t.threats).toEqual([]);
    expect(t.retired.map((r) => r.kind)).toEqual(["threat"]);
  });

  it("moves a duplicate component's threats to the kept one, retiring a title it already has", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    await run(
      documentComponent(ctx),
      component("Legacy API v1", { distinctFrom: ["Legacy API"] }),
    );
    await run(documentThreat(ctx), idor);
    await run(documentThreat(ctx), {
      ...idor,
      component: "Legacy API v1",
      controls: [],
    });
    await run(documentThreat(ctx), {
      ...idor,
      component: "Legacy API v1",
      title: "Enumerate transfers",
      controls: [],
    });
    await run(mergeRecords(ctx), {
      kind: "component",
      keep: "Legacy API",
      duplicate: "Legacy API v1",
    });
    const threats = loadTopology(ctx.session.rootPath).threats;
    expect(threats.map((t) => `${t.component}: ${t.title}`).sort()).toEqual([
      "Legacy API: Enumerate transfers",
      "Legacy API: Read any account by id",
    ]);
  });
});

describe("review_topology threat checks", () => {
  it("flags attack-path components with no threats, but not third-party services", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    const flagged = reviewTopologyRecords(ctx)
      .filter((i) => i.check === "no-threats")
      .map((i) => i.subject);
    expect(flagged).toEqual(["Legacy API"]);
    await run(documentThreat(ctx), idor);
    expect(
      reviewTopologyRecords(ctx).some((i) => i.check === "no-threats"),
    ).toBe(false);
  });

  it("flags a threat left on a retired component", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    await run(documentThreat(ctx), idor);
    await run(retireRecord(ctx), {
      kind: "component",
      name: "Legacy API",
      reason: "Removed.",
      evidence,
    });
    expect(
      reviewTopologyRecords(ctx).find(
        (i) => i.subject === "Legacy API: Read any account by id",
      )?.check,
    ).toBe("references-retired");
  });
});

describe("review_topology route coverage", () => {
  it("flags resources on the component that a route-listing threat leaves out", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    await run(documentThreat(ctx), {
      ...idor,
      routes: ["GET /v1/accounts/:id"],
    });
    await run(documentThreat(ctx), {
      ...idor,
      title: "Move money from any account",
      entryPoint: "POST https://legacy-api.pay.example/v1/transfers, body.from",
    });
    const flagged = () =>
      reviewTopologyRecords(ctx).filter((i) => i.check === "routes-left-off");
    expect(flagged()).toMatchObject([
      { subject: "Legacy API: Read any account by id", blocking: false },
    ]);
    const reviewed = await run(reviewTopology(ctx), {});
    expect(reviewed.notes).toMatchObject([{ check: "routes-left-off" }]);
    expect(reviewed.issues).not.toContainEqual(
      expect.objectContaining({ check: "routes-left-off" }),
    );
    expect(reviewed.issueCount).toBe((reviewed.issues as unknown[]).length);
    expect(flagged()[0].fix).toContain("/v1/transfers");
    await run(updateRecord(ctx), {
      kind: "threat",
      component: "Legacy API",
      name: "Read any account by id",
      changes: { routes: ["GET /v1/accounts/:id", "POST /v1/transfers"] },
      evidence,
    });
    expect(flagged()).toEqual([]);
  });
});

describe("review_topology unlisted routes", () => {
  it("flags a threat whose entry point names several resources but lists no routes", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    await run(documentThreat(ctx), {
      ...idor,
      entryPoint:
        "GET https://legacy-api.pay.example/v1/accounts/:id and POST /v1/transfers",
    });
    const flagged = () =>
      reviewTopologyRecords(ctx).filter((i) => i.check === "routes-unlisted");
    expect(flagged()).toMatchObject([
      { subject: "Legacy API: Read any account by id" },
    ]);
    expect(flagged()[0].fix).toContain("/v1/accounts, /v1/transfers");
    await run(updateRecord(ctx), {
      kind: "threat",
      component: "Legacy API",
      name: "Read any account by id",
      changes: { routes: ["GET /v1/accounts/:id", "POST /v1/transfers"] },
      evidence,
    });
    expect(flagged()).toEqual([]);
  });
});

describe("threats in the change set", () => {
  it("reports an added threat and a changed one under 'component: title'", async () => {
    const base = makeCtx();
    await seed(base);
    await run(documentThreat(base), idor);
    const next = makeCtx("ses_update");
    seedFromBaseline(next.session.rootPath, base.session.rootPath);
    await run(updateRecord(next), {
      kind: "threat",
      component: "Legacy API",
      name: "Read any account by id",
      changes: { likelihood: "low" },
      evidence,
    });
    await run(documentThreat(next), { ...idor, title: "Enumerate transfers" });
    const change = diffTopology(
      base.session.rootPath,
      next.session.rootPath,
      "ses_update",
    );
    expect(change.added.map((a) => `${a.kind}:${a.name}`)).toEqual([
      "threat:Legacy API: Enumerate transfers",
    ]);
    expect(change.changed.map((c) => [c.name, Object.keys(c.fields)])).toEqual([
      ["Legacy API: Read any account by id", ["likelihood"]],
    ]);
  });
});

describe("review_topology control linkage", () => {
  const check = (ctx: ToolContext, name: string) =>
    reviewTopologyRecords(ctx).filter((i) => i.check === name);

  it("flags a threat that names no controls on a component that has them", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    await run(documentThreat(ctx), { ...idor, controls: [] });
    const [issue] = check(ctx, "threat-without-controls");
    expect(issue).toMatchObject({
      subject: "Legacy API: Read any account by id",
      blocking: true,
    });
    expect(issue.fix).toContain("Legacy auth");
    await run(updateRecord(ctx), {
      kind: "threat",
      component: "Legacy API",
      name: "Read any account by id",
      changes: { controls: ["Legacy auth"] },
      evidence,
    });
    expect(check(ctx, "threat-without-controls")).toEqual([]);
  });

  it("does not flag a threat on a component no control applies to", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    await run(documentComponent(ctx), component("Ledger"));
    await run(documentThreat(ctx), {
      ...idor,
      component: "Ledger",
      controls: [],
    });
    expect(check(ctx, "threat-without-controls")).toEqual([]);
  });

  it("flags two controls with one name's words on a layer they share", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    await run(documentComponent(ctx), component("Ledger"));
    const control = (name: string, appliesTo: string[]) =>
      run(documentControl(ctx), {
        name,
        kind: "authentication",
        appliesTo,
        protects: "Callers.",
        evidence,
      });
    await control("Legacy API auth", ["Legacy API"]);
    await control("Legacy auth gateway", ["Ledger"]);
    await control("Ledger rate limit", ["Legacy API"]);
    expect(check(ctx, "duplicate-control")).toMatchObject([
      { subject: "Legacy auth / Legacy API auth", blocking: true },
    ]);
  });
});
