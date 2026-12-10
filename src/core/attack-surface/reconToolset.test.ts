import { describe, expect, it } from "vitest";
import { nativeAgentDefinition } from "../harness/agentSpawn";
import { inProcessSubagentSpawner } from "../harness/subagentSpawner";
import type { SessionInfo } from "../session";
import { listToolRegistryNames } from "../tools";
import type { ToolContext } from "../tools/types";
import { generalizedAttackSurfaceConfig } from "../agents/generalized-attack-surface/config";
import { reconWorkerConfig } from "../agents/recon-worker/config";
import { buildGeneralizedAttackSurfacePrompt } from "../agents/generalized-attack-surface/prompts";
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
      "computer_use",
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

// The roster a config's definition builds for this input, as a run would.
function rosterOf(
  config: Parameters<typeof nativeAgentDefinition>[0],
  input: Record<string, unknown>,
) {
  const opts = { session: { rootPath: "/tmp", targets: [] } } as never;
  const definition = nativeAgentDefinition(config, input, "");
  return {
    definition,
    tools: definition.activeTools(
      opts,
      definition.createState?.(opts) as never,
    ),
  };
}

describe("generalized attack-surface agent definition", () => {
  it("is an origin-driven orchestrator with the shared toolset", () => {
    const { definition, tools } = rosterOf(generalizedAttackSurfaceConfig, {
      target: "https://app.example",
    });
    expect(definition.name).toBe("generalized-attack-surface");
    expect(tools).toEqual(GENERALIZED_ATTACK_SURFACE_TOOLS);
  });

  it("drops excluded tools (host without durable clone/fan-out)", () => {
    const { tools } = rosterOf(generalizedAttackSurfaceConfig, {
      target: "https://app.example",
      excludeTools: ["spawn_recon_agent", "clone_repository"],
    });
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
    const { definition, tools } = rosterOf(reconWorkerConfig, { goal: "g" });
    expect(definition.role).toBe("worker");
    expect(tools).toEqual(RECON_WORKER_TOOLS);
    expect(tools).not.toContain("spawn_recon_agent");
  });

  it("honors excludeTools", () => {
    const { tools } = rosterOf(reconWorkerConfig, {
      goal: "g",
      excludeTools: ["browser_navigate", "computer_use"],
    });
    expect(tools).not.toContain("browser_navigate");
    expect(tools).not.toContain("computer_use");
    expect(tools).toContain("grep");
  });
});
