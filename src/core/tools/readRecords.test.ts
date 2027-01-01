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
  documentFlow,
  documentThreat,
} from "./documentTopology";
import { readRecords } from "./readRecords";
import { loadTopology } from "./topologyRecords";
import type { ToolContext } from "./types";

function makeCtx(): ToolContext {
  const root = mkdtempSync(join(tmpdir(), "apex-read-records-"));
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
  input: Record<string, unknown> = {},
): Promise<Record<string, unknown>> {
  return (await t.execute?.(
    { toolCallDescription: "test", ...input },
    { toolCallId: "tc", messages: [] },
  )) as Record<string, unknown>;
}

const evidence = [{ source: "source", detail: "IaC", ref: "infra/vpc.ts" }];

async function seed(ctx: ToolContext) {
  const ok = async (t: Tool, input: Record<string, unknown>) => {
    const out = await run(t, { evidence, ...input });
    expect(out.success, JSON.stringify(out)).toBe(true);
  };
  await ok(documentBoundary(ctx), {
    name: "Private subnets",
    kind: "subnet",
    description: "Workloads with no public address.",
  });
  for (const name of ["Console Web", "Job Queue"])
    await ok(documentComponent(ctx), {
      name,
      kind: name === "Job Queue" ? "queue" : "application",
      boundary: "Private subnets",
      exposure: name === "Job Queue" ? "private" : "public",
      atStake: "Every tenant's findings.",
      trustAssumptions: ["The session cookie identifies the user."],
    });
  await ok(documentFlow(ctx), {
    from: "Console Web",
    to: "Job Queue",
    label: "enqueue scan",
  });
  await ok(documentControl(ctx), {
    name: "Queue send policy",
    kind: "iam-policy",
    appliesTo: ["Job Queue"],
    protects: "Only the web role may send.",
  });
  await ok(documentThreat(ctx), {
    component: "Job Queue",
    title: "Scan jobs: a forged message runs a scan for another tenant",
    category: "tampering",
    scenario: "The consumer trusts the workspace id in the message body.",
    entryPoint: "sqs:SendMessage on the job queue",
    preconditions: ["Send access to the queue"],
    attackSteps: ["Send a message naming another workspace"],
    impact: "A scan runs with another tenant's credentials.",
    severity: "high",
    likelihood: "medium",
    likelihoodRationale: "Needs a foothold with send access.",
    controls: ["Queue send policy"],
    verification: "Send a message for a second test workspace.",
  });
}

describe("read_records", () => {
  it("says so when nothing is documented", async () => {
    const out = await run(readRecords(makeCtx()), { about: "Job Queue" });
    expect(out.message).toBe("Nothing has been documented in this run yet.");
  });

  it("returns an index of every record with no arguments", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    const out = await run(readRecords(ctx));
    expect(out.counts).toEqual({
      "attack-path": 0,
      boundary: 1,
      component: 2,
      flow: 1,
      control: 1,
      threat: 1,
    });
    const id = (kind: "components" | "controls", name: string) =>
      loadTopology(ctx.session.rootPath)[kind].find((r) => r.name === name)?.id;
    expect(out.index).toMatchObject({
      components: [
        `Console Web (application, in Private subnets, public) [${id("components", "Console Web")}]`,
        `Job Queue (queue, in Private subnets, private) [${id("components", "Job Queue")}]`,
      ],
      flows: ["Console Web → Job Queue: enqueue scan"],
      controls: [
        `Queue send policy (iam-policy, on Job Queue) [${id("controls", "Queue send policy")}]`,
      ],
    });
  });

  it("returns a component in full with its flows, controls and threats", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    const out = await run(readRecords(ctx), { about: "job queue" });
    const records = out.records as Record<string, unknown>[];
    expect(records.map((r) => r.recordKind)).toEqual([
      "component",
      "flow",
      "control",
      "threat",
    ]);
    expect(records[3]).toMatchObject({
      attackSteps: ["Send a message naming another workspace"],
      evidence,
    });
    expect(records[0]).not.toHaveProperty("recordedSeq");
  });

  it("filters by kind and names what to do when a name matches nothing", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    const threats = await run(readRecords(ctx), { kind: "threat" });
    expect(threats.counts).toMatchObject({ threat: 1, component: 0 });
    const none = await run(readRecords(ctx), { about: "Redis" });
    expect(none.message).toContain('No record is named or refers to "Redis"');
  });

  it("returns the index when the full records are too large", async () => {
    const ctx = makeCtx();
    await seed(ctx);
    for (let i = 0; i < 40; i++)
      await run(documentThreat(ctx), {
        component: "Job Queue",
        title: `Scan jobs: variant ${i}`,
        category: "tampering",
        scenario: "x".repeat(2000),
        entryPoint: "sqs:SendMessage",
        preconditions: ["Send access"],
        attackSteps: ["Send"],
        impact: "Cross-tenant scan.",
        severity: "high",
        likelihood: "medium",
        likelihoodRationale: "Foothold needed.",
        controls: ["Queue send policy"],
        verification: "Send one.",
        evidence,
      });
    const out = await run(readRecords(ctx), { kind: "threat" });
    expect(out.records).toBeUndefined();
    expect((out.index as { threats: string[] }).threats).toHaveLength(41);
    expect(out.message).toContain("too large");
  });
});
