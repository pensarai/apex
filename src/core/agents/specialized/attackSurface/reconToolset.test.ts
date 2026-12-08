import { describe, expect, it } from "vitest";
import type { SessionInfo } from "../../../session";
import { pentestSkill } from "../../../skills/builtins/pentest";
import { createToolsetState, toggleTool } from "../../../toolset";
import { inProcessSubagentSpawner } from "../../offSecAgent/subagentSpawner";
import {
  ALL_TOOL_NAMES,
  createToolsForNames,
  listToolRegistryNames,
  OPERATOR_TOOL_NAMES,
  PLAN_MODE_TOOL_NAMES,
} from "../../offSecAgent/tools";
import type { ToolContext } from "../../offSecAgent/tools/types";
import { reconWorkerDefinition } from "../reconWorker/agent";
import { generalizedAttackSurfaceDefinition } from "./generalizedAgent";
import { buildGeneralizedAttackSurfacePrompt } from "./generalizedPrompts";
import {
  GENERALIZED_ATTACK_SURFACE_TOOLS,
  RECON_WORKER_TOOLS,
} from "./reconToolset";

describe("recon toolsets", () => {
  it("shares the primitive toolset between orchestrator and worker", () => {
    for (const t of RECON_WORKER_TOOLS) {
      expect(GENERALIZED_ATTACK_SURFACE_TOOLS).toContain(t);
    }
    for (const t of [
      "execute_command",
      "http_request",
      "grep",
      "read_file",
      "web_search",
      "clone_repository",
      "document_component",
    ]) {
      expect(RECON_WORKER_TOOLS).toContain(t);
    }
  });

  it("gives spawn + finalize only to the orchestrator", () => {
    expect(GENERALIZED_ATTACK_SURFACE_TOOLS).toContain("spawn_recon_agent");
    expect(GENERALIZED_ATTACK_SURFACE_TOOLS).toContain(
      "create_attack_surface_report",
    );
    expect(RECON_WORKER_TOOLS).not.toContain("spawn_recon_agent");
    expect(RECON_WORKER_TOOLS).not.toContain("create_attack_surface_report");
  });

  it("does not enumerate endpoints (no document_endpoint)", () => {
    expect(GENERALIZED_ATTACK_SURFACE_TOOLS).not.toContain("document_endpoint");
    expect(RECON_WORKER_TOOLS).not.toContain("document_endpoint");
  });

  it("registers the new tools in the canonical registry", () => {
    const ctx = {
      subagentSpawner: inProcessSubagentSpawner,
      session: { id: "s", rootPath: "/tmp" } as SessionInfo,
      agentCwd: "/tmp",
    } as ToolContext;
    const names = listToolRegistryNames(ctx);
    expect(names).toContain("clone_repository");
    expect(names).toContain("spawn_recon_agent");
  });
});

describe("operator reconnaissance access", () => {
  it("does not expose or instruct the operator to use the fixed pentest pipeline", () => {
    const ctx = {
      subagentSpawner: inProcessSubagentSpawner,
      session: { id: "s", rootPath: "/tmp" } as SessionInfo,
      agentCwd: "/tmp",
    } as ToolContext;
    const removedTool = "run_pentest_workflow";
    expect(listToolRegistryNames(ctx)).not.toContain(removedTool);
    expect(ALL_TOOL_NAMES).not.toContain(removedTool);
    expect(OPERATOR_TOOL_NAMES).not.toContain(removedTool);
    expect(createToolsetState().enabledTools).not.toHaveProperty(removedTool);
    expect(pentestSkill.instructions).not.toContain(removedTool);
    expect(OPERATOR_TOOL_NAMES).toContain("spawn_pentest_agent");
  });

  it("excludes legacy recon entry points from the default and plan rosters", () => {
    for (const name of [
      "document_app",
      "document_endpoint",
      "run_attack_surface",
      "spawn_coding_agent",
    ] as const) {
      expect(OPERATOR_TOOL_NAMES).not.toContain(name);
      expect(PLAN_MODE_TOOL_NAMES).not.toContain(name);
    }
  });

  const topologyTools = [
    "document_boundary",
    "document_component",
    "document_flow",
    "document_control",
    "document_threat",
    "review_topology",
    "update_record",
    "merge_records",
    "retire_record",
    "spawn_recon_agent",
    "clone_repository",
    "create_attack_surface_report",
  ] as const;

  it("constructs the documented recon tools from the default operator roster", () => {
    const ctx = {
      subagentSpawner: inProcessSubagentSpawner,
      session: { id: "s", rootPath: "/tmp" } as SessionInfo,
      agentCwd: "/tmp",
    } as ToolContext;
    const selected = topologyTools.filter((name) =>
      OPERATOR_TOOL_NAMES.includes(name),
    );
    expect(Object.keys(createToolsForNames(ctx, selected)).sort()).toEqual(
      [...topologyTools].sort(),
    );
  });

  it("does not enable topology mutation or delegation in plan mode", () => {
    for (const name of topologyTools) {
      expect(PLAN_MODE_TOOL_NAMES).not.toContain(name);
    }
  });

  it.each([
    "web-pentest",
    "recon-only",
  ])("includes topology tools in the %s session preset while honoring explicit disable", (preset) => {
    const state = createToolsetState(preset);
    for (const name of topologyTools)
      expect(state.enabledTools[name]).toBe(true);
    const disabled = toggleTool(state, "spawn_recon_agent", false);
    expect(disabled.enabledTools.spawn_recon_agent).toBe(false);
    expect(disabled.enabledTools.document_flow).toBe(true);
  });

  it("keeps topology mapping out of the minimal preset", () => {
    const state = createToolsetState("minimal");
    for (const name of topologyTools)
      expect(state.enabledTools[name]).toBe(false);
  });
});

describe("generalized attack-surface agent definition", () => {
  it("is an origin-driven orchestrator with the shared toolset", () => {
    expect(generalizedAttackSurfaceDefinition.name).toBe(
      "generalized-attack-surface",
    );
    expect(generalizedAttackSurfaceDefinition.role).toBe("orchestrator");
    const tools = generalizedAttackSurfaceDefinition.activeTools(
      {} as never,
      {} as never,
    );
    expect(tools).toEqual(GENERALIZED_ATTACK_SURFACE_TOOLS);
  });

  it("drops excluded tools (host without durable clone/fan-out)", () => {
    const tools = generalizedAttackSurfaceDefinition.activeTools(
      { excludeTools: ["spawn_recon_agent", "clone_repository"] } as never,
      {} as never,
    );
    expect(tools).not.toContain("spawn_recon_agent");
    expect(tools).not.toContain("clone_repository");
    expect(tools).toContain("document_component");
    expect(tools).toContain("execute_command");
  });

  it("builds a prompt that names the origin and connected repos", () => {
    const prompt = buildGeneralizedAttackSurfacePrompt(
      ["https://app.example.com"],
      [{ name: "acme-api", url: "https://github.com/acme/acme-api.git" }],
      undefined,
    );
    expect(prompt).toContain("ORIGIN: https://app.example.com");
    expect(prompt).toContain("acme-api");
  });

  it("names every origin of a multi-origin system", () => {
    const prompt = buildGeneralizedAttackSurfacePrompt(
      ["https://app.example.com", "https://vpn.example.com"],
      [],
      undefined,
    );
    expect(prompt).toContain("ORIGINS (one system):");
    expect(prompt).toContain("- https://app.example.com");
    expect(prompt).toContain("- https://vpn.example.com");
  });
});

describe("recon worker definition", () => {
  it("is a worker that cannot spawn or finalize", () => {
    const def = reconWorkerDefinition();
    expect(def.role).toBe("worker");
    const tools = def.activeTools({ goal: "g" } as never, undefined as never);
    expect(tools).toEqual(RECON_WORKER_TOOLS);
    expect(tools).not.toContain("spawn_recon_agent");
  });

  it("honors excludeTools", () => {
    const def = reconWorkerDefinition();
    const tools = def.activeTools(
      { goal: "g", excludeTools: ["browser_navigate"] } as never,
      undefined as never,
    );
    expect(tools).not.toContain("browser_navigate");
    expect(tools).toContain("grep");
  });
});
