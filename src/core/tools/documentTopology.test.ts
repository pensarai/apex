import { mkdtempSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Tool } from "ai";
import { describe, expect, it } from "vitest";
import { inProcessSubagentSpawner } from "../harness/subagentSpawner";
import type { SessionInfo } from "../session";
import {
  documentAttackPath,
  documentBoundary,
  documentComponent,
  documentControl,
  documentFlow,
  documentThreat,
  mergeRecords,
  RecordRejection,
  retireRecord,
  reviewTopologyRecords,
  updateRecord,
} from "./documentTopology";
import { readRecords } from "./readRecords";
import { loadTopology, THREAT_ACTORS } from "./topologyRecords";
import type { ToolContext } from "./types";

function makeCtx(): ToolContext {
  const root = mkdtempSync(join(tmpdir(), "apex-topology-"));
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

async function run(
  t: Tool,
  input: Record<string, unknown>,
): Promise<Record<string, unknown>> {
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

function parses(t: Tool, input: Record<string, unknown>): boolean {
  return (
    t.inputSchema as { safeParse: (v: unknown) => { success: boolean } }
  ).safeParse({ toolCallDescription: "x", ...input }).success;
}

const fromSource = [{ source: "source", detail: "IaC", ref: "infra/vpc.ts" }];

const web = {
  name: "Console Web",
  kind: "application",
  boundary: "Private subnets",
  exposure: "public",
  description: "Serves the dashboard; operated by the organization.",
  atStake: "Every tenant's findings through server actions.",
  trustAssumptions: ["The AuthKit session cookie identifies the user."],
  evidence: fromSource,
};

const aurora = {
  name: "Aurora PostgreSQL",
  kind: "database",
  boundary: "Private subnets",
  exposure: "private",
  usedBy: ["console web"],
  description: "Primary datastore; operated by the organization.",
  atStake: "All tenants' data and encrypted credentials.",
  trustAssumptions: ["Any caller holding the proxy IAM role."],
  evidence: fromSource,
};

async function seed(ctx: ToolContext) {
  await run(documentBoundary(ctx), {
    name: "AWS account",
    kind: "cloud-account",
    evidence: fromSource,
  });
  await run(documentBoundary(ctx), {
    name: "Private subnets",
    kind: "subnet",
    parent: "AWS account",
    evidence: fromSource,
  });
  await run(documentComponent(ctx), web);
}

describe("document_boundary", () => {
  it("requires the parent boundary to be documented first", async () => {
    const res = await run(documentBoundary(makeCtx()), {
      name: "Private subnets",
      kind: "subnet",
      parent: "Console VPC",
      evidence: fromSource,
    });
    expect(res.error).toBe("unknown_boundary");
  });

  it("rejects a record without evidence", () => {
    expect(
      parses(documentBoundary(makeCtx()), {
        name: "VPC",
        kind: "vpc",
        evidence: [],
      }),
    ).toBe(false);
  });
});

describe("document_component", () => {
  it("requires what is at stake and what the component trusts", () => {
    const { atStake: _, trustAssumptions: __, ...withoutThreatModel } = aurora;
    expect(parses(documentComponent(makeCtx()), withoutThreatModel)).toBe(
      false,
    );
    expect(parses(documentComponent(makeCtx()), aurora)).toBe(true);
  });

  it("places a private datastore in a boundary used by an application", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    const res = await run(documentComponent(ctx), aurora);
    expect(res.success).toBe(true);
    expect(
      readdirSync(join(ctx.session.rootPath, "topology")).filter((f) =>
        f.startsWith("component_aurora_postgresql_"),
      ),
    ).toHaveLength(1);
  });

  it("retains a confirmed repository when another worker enriches the same component", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    await run(documentComponent(ctx), { ...web, repository: "console" });
    await run(documentComponent(ctx), { ...web, tech: "Next.js" });
    expect(loadTopology(ctx.session.rootPath).components).toMatchObject([
      { repository: "console", tech: "Next.js" },
    ]);
    await run(documentComponent(ctx), { ...web, repository: "new-console" });
    expect(loadTopology(ctx.session.rootPath).components[0].repository).toBe(
      "new-console",
    );
  });

  it("refuses an undocumented boundary", async () => {
    const res = await run(documentComponent(makeCtx()), web);
    expect(res.error).toBe("unknown_boundary");
  });

  it("only accepts applications in usedBy", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    await run(documentComponent(ctx), aurora);
    const res = await run(documentComponent(ctx), {
      ...aurora,
      name: "Redis",
      kind: "cache",
      usedBy: ["Aurora PostgreSQL"],
    });
    expect(res.error).toBe("unknown_application");
    expect(res.message).toContain("console web");
  });
});

describe("document_flow", () => {
  it("connects documented components and refuses unknown ones", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    await run(documentComponent(ctx), aurora);
    const ok = await run(documentFlow(ctx), {
      from: "Console Web",
      to: "Aurora PostgreSQL",
      label: "RDS Proxy",
      evidence: fromSource,
    });
    expect(ok.success).toBe(true);
    const bad = await run(documentFlow(ctx), {
      from: "Console Web",
      to: "Redis",
      label: "cache",
      evidence: fromSource,
    });
    expect(bad.error).toBe("unknown_component");
  });
});

describe("document_control", () => {
  const control = {
    name: "Workspace authorization",
    kind: "tenant-isolation",
    protects:
      "Every server action checks the caller belongs to the workspace it names.",
    gaps: "Enforced per handler in application code; the database has no row-level policy.",
    evidence: fromSource,
  };

  it("attaches to boundaries and components", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    const res = await run(documentControl(ctx), {
      ...control,
      appliesTo: ["Private subnets", "Console Web"],
    });
    expect(res.success).toBe(true);
  });

  it("refuses a layer that was never documented", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    const res = await run(documentControl(ctx), {
      ...control,
      appliesTo: ["Console Web", "Admin API"],
    });
    expect(res.error).toBe("unknown_layer");
  });
});

/** A threat as recorded before threats had to be testable. */
const untestableThreat = (component: string) => ({
  component,
  title: `Abuse ${component}`,
  category: "elevation-of-privilege",
  scenario: `An attacker reaches ${component} and abuses what it trusts.`,
  preconditions: [],
  impact: "Tenant data.",
  likelihood: "medium",
  likelihoodRationale: "Reachable from the internet.",
  evidence: fromSource,
});

/** One testable threat, enough to satisfy review_topology's threat checks. */
async function threaten(ctx: ToolContext, component: string) {
  await run(documentThreat(ctx), {
    ...untestableThreat(component),
    entryPoint: "POST https://app.example.com/api/orders, body.accountId",
    attackSteps: [
      "Sign in as tenant A",
      "Replay the order request with tenant B's accountId",
    ],
    severity: "critical",
    controls: [],
    verification:
      "The response returns tenant B's orders; a 403 shows the check holds.",
  });
}

describe("threat-model coverage", () => {
  const jewel = { ...web, crownJewel: "Tenant data" };
  const control = {
    name: "Tenant isolation on orders",
    kind: "tenant-isolation",
    appliesTo: [web.name],
    protects: "Orders are read only by their tenant.",
    evidence: fromSource,
  };
  const checks = (ctx: ToolContext, check: string) =>
    reviewTopologyRecords(ctx).filter((i) => i.check === check);

  it("names the actors with no threat toward a crown jewel, until each has one", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    await run(documentComponent(ctx), jewel);
    await run(documentThreat(ctx), {
      ...untestableThreat(web.name),
      actor: "other-tenant",
    });
    expect(checks(ctx, "no-crown-jewels")).toEqual([]);
    expect(checks(ctx, "crown-jewel-uncovered")).toMatchObject([
      {
        subject:
          "Tenant data: external-unauthenticated, authenticated-user, privileged-insider, compromised-component, third-party",
        blocking: true,
      },
    ]);
    for (const actor of THREAT_ACTORS)
      await run(documentThreat(ctx), {
        ...untestableThreat(web.name),
        title: `Orders: ${actor}`,
        actor,
      });
    expect(checks(ctx, "crown-jewel-uncovered")).toEqual([]);
  });

  it("keeps an attack path as its own record and notes a crown jewel no path ends at", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    await run(documentComponent(ctx), jewel);
    expect(checks(ctx, "crown-jewel-no-path")).toMatchObject([
      { subject: "Tenant data", blocking: false },
    ]);
    const path = {
      title: "Internet to tenant data through the web app",
      actor: "external-unauthenticated",
      crownJewel: "tenant data",
      path: "From the internet the attacker reaches the web app, then its database credentials, then every tenant's orders.",
      evidence: fromSource,
    };
    const first = await run(documentAttackPath(ctx), path);
    expect(first).toMatchObject({ success: true });
    expect(String(first.id)).toMatch(/^pth_/);
    const again = await run(documentAttackPath(ctx), {
      ...path,
      path: "Rewritten.",
    });
    expect(again.id).toBe(first.id);
    const topology = loadTopology(ctx.session.rootPath);
    expect(topology.attackPaths).toMatchObject([
      { id: first.id, title: path.title, path: "Rewritten." },
    ]);
    expect(topology.attackPaths[0]).not.toHaveProperty("componentId");
    expect(checks(ctx, "crown-jewel-no-path")).toEqual([]);

    const updated = await run(updateRecord(ctx), {
      kind: "attack-path",
      id: String(first.id),
      changes: { path: "Through the API instead." },
      evidence: fromSource,
    });
    expect(updated).toMatchObject({ success: true, changed: ["path"] });
    expect(loadTopology(ctx.session.rootPath).attackPaths).toMatchObject([
      { id: first.id, title: path.title, path: "Through the API instead." },
    ]);

    const read = await run(readRecords(ctx), { kind: "attack-path" });
    expect(read.counts).toMatchObject({ "attack-path": 1 });
    await run(retireRecord(ctx), {
      kind: "attack-path",
      name: path.title,
      reason: "The web app holds no database credentials.",
    });
    expect(loadTopology(ctx.session.rootPath).attackPaths).toEqual([]);
  });

  it("reports a control no threat puts to the test, once threat modeling has started", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    await run(documentControl(ctx), control);
    expect(checks(ctx, "boundary-untested")).toEqual([]);
    await threaten(ctx, web.name);
    expect(checks(ctx, "boundary-untested")).toMatchObject([
      { subject: control.name, blocking: true },
    ]);
    await run(updateRecord(ctx), {
      kind: "threat",
      name: `Abuse ${web.name}`,
      component: web.name,
      changes: { controls: [control.name] },
      evidence: fromSource,
    });
    expect(checks(ctx, "boundary-untested")).toEqual([]);
  });

  it("makes a component no threat ends on a note, not an issue", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    expect(checks(ctx, "no-threats")).toMatchObject([
      { subject: web.name, blocking: false },
    ]);
  });
});

describe("route-listed threats", () => {
  it("keeps the routes and volume need a threat records, and lets update_record change them", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    await threaten(ctx, web.name);
    await run(updateRecord(ctx), {
      kind: "threat",
      name: `Abuse ${web.name}`,
      component: web.name,
      changes: {
        routes: ["GET /api/orders/:id", "PUT /api/invoices/:id"],
        volumetric: true,
      },
      evidence: fromSource,
    });
    expect(loadTopology(ctx.session.rootPath).threats[0]).toMatchObject({
      routes: ["GET /api/orders/:id", "PUT /api/invoices/:id"],
      volumetric: true,
    });
  });
});

describe("review_topology threat testability", () => {
  it("flags a threat a pentest cannot act on, until update_record completes it", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    await run(documentThreat(ctx), untestableThreat(web.name));

    const issue = reviewTopologyRecords(ctx).find(
      (i) => i.check === "threat-untestable",
    );
    expect(issue?.fix).toContain(
      "entry point, attack steps, severity, verification",
    );

    const result = await run(updateRecord(ctx), {
      kind: "threat",
      name: `Abuse ${web.name}`,
      component: web.name,
      changes: {
        entryPoint: "GET https://app.example.com/api/orders?accountId=",
        attackSteps: ["Sign in as tenant A", "Request tenant B's orders"],
        severity: "high",
        verification: "Tenant B's orders come back.",
      },
      evidence: fromSource,
    });
    expect(result.name).toBe(`Abuse ${web.name}`);
    expect(result.message).toContain(`Abuse ${web.name}`);
    expect(reviewTopologyRecords(ctx).map((i) => i.check)).not.toContain(
      "threat-untestable",
    );
  });
});

describe("review_topology", () => {
  async function vpcSeed(ctx: ToolContext) {
    for (const b of [
      { name: "Account", kind: "cloud-account" },
      { name: "VPC", kind: "vpc", parent: "Account" },
      { name: "Private", kind: "subnet", parent: "VPC" },
    ])
      await run(documentBoundary(ctx), { ...b, evidence: fromSource });
  }

  it("flags VPC-level placement, two-part names, missing hosts, and unconnected components", async () => {
    const ctx = makeCtx();
    await vpcSeed(ctx);
    await run(documentComponent(ctx), {
      ...web,
      name: "Gateway (Worker + Lambda)",
      boundary: "VPC",
    });
    const checks = reviewTopologyRecords(ctx)
      .map((i) => i.check)
      .sort();
    expect(checks).toEqual([
      "names-two-parts",
      "no-crown-jewels",
      "no-threats",
      "placed-at-vpc-level",
      "public-without-host",
      "unconnected",
    ]);
  });

  it("flags a VPC with no subnet tiers", async () => {
    const ctx = makeCtx();
    await run(documentBoundary(ctx), {
      name: "Account",
      kind: "cloud-account",
      evidence: fromSource,
    });
    await run(documentBoundary(ctx), {
      name: "VPC",
      kind: "vpc",
      parent: "Account",
      evidence: fromSource,
    });
    expect(reviewTopologyRecords(ctx).map((i) => i.check)).toEqual([
      "vpc-without-subnets",
    ]);
  });

  it("passes a placed, hosted, connected topology", async () => {
    const ctx = makeCtx();
    await vpcSeed(ctx);
    await run(documentComponent(ctx), {
      ...web,
      boundary: "Private",
      endpoints: ["https://console.example"],
    });
    await run(documentComponent(ctx), { ...aurora, boundary: "Private" });
    await run(documentFlow(ctx), {
      from: "Console Web",
      to: "Aurora PostgreSQL",
      label: "SQL",
      evidence: fromSource,
    });
    await threaten(ctx, "Console Web");
    await threaten(ctx, "Aurora PostgreSQL");
    expect(reviewTopologyRecords(ctx).map((i) => i.check)).toEqual([
      "no-crown-jewels",
    ]);
  });

  const androidApp = {
    name: "Android app",
    kind: "client",
    exposure: "public",
    endpoints: ["example://pay"],
    description: "The shipped Android client; runs on the user's device.",
    atStake: "The session token and every host and key it ships.",
    trustAssumptions: ["Deep links come from the user."],
    evidence: fromSource,
  };

  async function deviceSeed(ctx: ToolContext) {
    await vpcSeed(ctx);
    await run(documentBoundary(ctx), {
      name: "User devices",
      kind: "user-device",
      evidence: fromSource,
    });
  }

  it("flags a client outside a user-device boundary", async () => {
    const ctx = makeCtx();
    await deviceSeed(ctx);
    await run(documentComponent(ctx), { ...androidApp, boundary: "Private" });
    expect(
      reviewTopologyRecords(ctx).find((i) => i.check === "client-off-device"),
    ).toMatchObject({ subject: "Android app" });
  });

  it("flags a non-client inside a user-device boundary", async () => {
    const ctx = makeCtx();
    await deviceSeed(ctx);
    await run(documentComponent(ctx), {
      ...web,
      boundary: "User devices",
      endpoints: ["https://console.example"],
    });
    expect(
      reviewTopologyRecords(ctx).find((i) => i.check === "client-off-device"),
    ).toMatchObject({ subject: "Console Web" });
  });

  it("passes a client on a user device that calls an application", async () => {
    const ctx = makeCtx();
    await deviceSeed(ctx);
    await run(documentComponent(ctx), {
      ...web,
      boundary: "Private",
      endpoints: ["https://console.example"],
    });
    await run(documentComponent(ctx), {
      ...androidApp,
      boundary: "User devices",
    });
    await run(documentFlow(ctx), {
      from: "Android app",
      to: "Console Web",
      label: "HTTPS API",
      evidence: fromSource,
    });
    await threaten(ctx, "Console Web");
    await threaten(ctx, "Android app");
    expect(reviewTopologyRecords(ctx).map((i) => i.check)).toEqual([
      "no-crown-jewels",
    ]);
  });
});

describe("sandboxed topology tool outputs", () => {
  it("omits host filepath from all mutation tools when backends.sandboxed is true", async () => {
    const base = makeCtx();
    const ctx: ToolContext = {
      ...base,
      backends: { sandboxed: true } as ToolContext["backends"],
    };

    const b1 = await run(documentBoundary(ctx), {
      name: "AWS account",
      kind: "cloud-account",
      evidence: fromSource,
    });
    const b2 = await run(documentBoundary(ctx), {
      name: "Private subnets",
      kind: "subnet",
      parent: "AWS account",
      evidence: fromSource,
    });
    const c1 = await run(documentComponent(ctx), web);
    const c2 = await run(documentComponent(ctx), aurora);
    const f1 = await run(documentFlow(ctx), {
      from: "Console Web",
      to: "Aurora PostgreSQL",
      label: "SQL",
      evidence: fromSource,
    });
    const ctrl = await run(documentControl(ctx), {
      name: "RDS IAM Auth",
      kind: "authz",
      appliesTo: ["Aurora PostgreSQL"],
      protects: "Database access",
      gaps: "None noted",
      evidence: fromSource,
    });
    const threat = await run(documentThreat(ctx), {
      component: "Console Web",
      title: "Session hijacking",
      category: "spoofing",
      severity: "high",
      description: "Stolen cookie grants tenant access.",
      evidence: fromSource,
    });
    const upd = await run(updateRecord(ctx), {
      kind: "component",
      name: "Console Web",
      changes: { tech: "Next.js" },
      evidence: fromSource,
    });
    const ret = await run(retireRecord(ctx), {
      kind: "control",
      name: "RDS IAM Auth",
      reason: "Replaced",
      evidence: fromSource,
    });

    for (const res of [b1, b2, c1, c2, f1, ctrl, threat, upd, ret]) {
      expect(res.success).toBe(true);
      expect(res.filepath).toBeUndefined();
      expect(JSON.stringify(res)).not.toContain(ctx.session.rootPath);
    }
    expect(loadTopology(ctx.session.rootPath).components).toHaveLength(2);
  });
});

describe("references stay resolvable", () => {
  const threat = {
    component: "console web",
    title: "Reports: read another tenant's report",
    category: "information-disclosure",
    entryPoint: "GET https://console.example/api/reports/:id",
    scenario: "A member of one workspace requests another workspace's report.",
    attackSteps: ["Sign in as tenant A", "Request tenant B's report id"],
    preconditions: ["An account in any workspace"],
    impact: "Another tenant's findings.",
    severity: "critical",
    likelihood: "low",
    likelihoodRationale: "The handler checks workspace membership.",
    actor: "other-tenant",
    controlState: "holds",
    controls: [],
    verification: "The request returns 404.",
    evidence: fromSource,
  };
  const control = (name: string, appliesTo: string[]) => ({
    name,
    kind: "tenant-isolation",
    appliesTo,
    protects: "Reports are read only by their workspace.",
    evidence: fromSource,
  });

  it("stores the documented name, not the spelling the writer used", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    await run(documentControl(ctx), control("Report scoping", ["CONSOLE WEB"]));
    await run(documentThreat(ctx), { ...threat, controls: ["report SCOPING"] });
    const { threats, controls } = loadTopology(ctx.session.rootPath);
    expect(threats[0]?.component).toBe("Console Web");
    expect(threats[0]?.controls).toEqual(["Report scoping"]);
    expect(controls[0]?.appliesTo).toEqual(["Console Web"]);
  });

  it("requires a threat to say what the evidence shows about its controls", () => {
    const { controlState: _, ...without } = threat;
    expect(parses(documentThreat(makeCtx()), without)).toBe(false);
    expect(parses(documentThreat(makeCtx()), threat)).toBe(true);
  });

  it("reports a threat that names a retired control", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    await run(documentControl(ctx), control("Report scoping", ["Console Web"]));
    await run(documentThreat(ctx), { ...threat, controls: ["Report scoping"] });
    await run(retireRecord(ctx), {
      kind: "control",
      name: "Report scoping",
      reason: "Duplicate",
      evidence: fromSource,
    });
    expect(
      reviewTopologyRecords(ctx).filter(
        (i) => i.check === "references-retired",
      ),
    ).toHaveLength(1);
  });

  it("merging a duplicate control moves the threats that named it", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    await run(documentComponent(ctx), { ...aurora, usedBy: undefined });
    await run(documentControl(ctx), control("Report scoping", ["Console Web"]));
    await run(
      documentControl(ctx),
      control("Report tenant check", ["Aurora PostgreSQL"]),
    );
    await run(documentThreat(ctx), {
      ...threat,
      controls: ["Report tenant check"],
    });
    const res = await run(mergeRecords(ctx), {
      kind: "control",
      keep: "Report scoping",
      duplicate: "Report tenant check",
    });
    expect(res.success).toBe(true);
    const { threats, controls } = loadTopology(ctx.session.rootPath);
    expect(threats[0]?.controls).toEqual(["Report scoping"]);
    expect(controls).toHaveLength(1);
    expect(controls[0]?.appliesTo).toEqual([
      "Console Web",
      "Aurora PostgreSQL",
    ]);
    expect(
      reviewTopologyRecords(ctx).filter(
        (i) => i.check === "references-retired",
      ),
    ).toHaveLength(0);
  });

  it("reports a component with no description", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    const undescribed = () =>
      reviewTopologyRecords(ctx).filter(
        (i) => i.check === "component-undescribed",
      );
    expect(undescribed()).toHaveLength(0);
    await run(updateRecord(ctx), {
      kind: "component",
      name: "Console Web",
      changes: { description: " " },
      evidence: fromSource,
    });
    expect(undescribed()).toHaveLength(1);
  });
});
