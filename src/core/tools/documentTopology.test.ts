import { mkdtempSync, readdirSync } from "node:fs";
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
  documentFlow,
  documentThreat,
  retireRecord,
  reviewTopologyRecords,
  updateRecord,
} from "./documentTopology";
import { loadTopology } from "./topologyRecords";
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
  return (await t.execute?.(
    { toolCallDescription: "test", ...input },
    { toolCallId: "tc", messages: [] },
  )) as Record<string, unknown>;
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

describe("component interfaces and repeating threats", () => {
  it("keeps a component's interfaces and a threat's repeat and volume needs, and lets update_record change them", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    await threaten(ctx, web.name);
    await run(updateRecord(ctx), {
      kind: "component",
      name: web.name,
      changes: { interfaces: ["GET /api/orders/:id", "PUT /api/invoices/:id"] },
      evidence: fromSource,
    });
    await run(updateRecord(ctx), {
      kind: "threat",
      name: `Abuse ${web.name}`,
      component: web.name,
      changes: { repeats: true, volumetric: true },
      evidence: fromSource,
    });
    const topology = loadTopology(ctx.session.rootPath);
    expect(topology.components.find((c) => c.name === web.name)).toMatchObject({
      interfaces: ["GET /api/orders/:id", "PUT /api/invoices/:id"],
    });
    expect(topology.threats[0]).toMatchObject({
      repeats: true,
      volumetric: true,
    });
    expect(topology.threats[0]).not.toHaveProperty("routes");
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
    expect(reviewTopologyRecords(ctx)).toEqual([]);
  });

  const androidApp = {
    name: "Android app",
    kind: "client",
    exposure: "public",
    endpoints: ["example://pay"],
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
    expect(reviewTopologyRecords(ctx)).toEqual([]);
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
