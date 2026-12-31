import { describe, expect, it } from "vitest";
import { generalizedAttackSurfaceConfig } from "../agents/generalized-attack-surface/config";
import {
  buildGeneralizedAttackSurfacePrompt,
  GENERALIZED_ATTACK_SURFACE_SYSTEM_PROMPT,
} from "../agents/generalized-attack-surface/prompts";
import { reconWorkerConfig } from "../agents/recon-worker/config";
import { RECON_WORKER_SYSTEM_PROMPT } from "../agents/recon-worker/prompts";
import { nativeAgentDefinition } from "../harness/agentSpawn";
import { inProcessSubagentSpawner } from "../harness/subagentSpawner";
import type { SessionInfo } from "../session";
import { listToolRegistryNames } from "../tools";
import type { ToolContext } from "../tools/types";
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
      "browser_navigate",
      "grep",
      "read_file",
      "web_search",
      "clone_repository",
      "document_component",
    ]) {
      expect(RECON_WORKER_TOOLS).toContain(t);
    }
  });

  it("keeps recon to analysis: no tool that signs in, drives a page, or reads an inbox", () => {
    for (const t of [
      "browser_fill",
      "browser_click",
      "browser_evaluate",
      "computer_use",
      "send_email",
      "email_list_inboxes",
      "email_list_messages",
      "email_search_messages",
      "email_get_message",
      "sms_list_messages",
      "delegate_to_auth_subagent",
    ]) {
      expect(GENERALIZED_ATTACK_SURFACE_TOOLS).not.toContain(t);
    }
  });

  it("tells recon and its workers to analyze rather than test", () => {
    expect(GENERALIZED_ATTACK_SURFACE_SYSTEM_PROMPT).toContain(
      "Recon is analysis, not testing.",
    );
    expect(GENERALIZED_ATTACK_SURFACE_SYSTEM_PROMPT).toContain(
      "Never log in, never exploit a weakness to confirm it, and never send a request that changes state or sets off a feature",
    );
    expect(GENERALIZED_ATTACK_SURFACE_SYSTEM_PROMPT).toContain(
      "Write the test down; do not run it.",
    );
    expect(RECON_WORKER_SYSTEM_PROMPT).toContain(
      "Recon is analysis, not testing.",
    );
    expect(RECON_WORKER_SYSTEM_PROMPT).toContain(
      "Never log in, never exploit a weakness to confirm it, and never send a request that changes state or sets off a feature",
    );
  });

  it("gives spawn + finalize only to the orchestrator", () => {
    expect(GENERALIZED_ATTACK_SURFACE_TOOLS).toContain("spawn_recon_agent");
    expect(GENERALIZED_ATTACK_SURFACE_TOOLS).toContain(
      "create_attack_surface_report",
    );
    expect(RECON_WORKER_TOOLS).not.toContain("spawn_recon_agent");
    expect(RECON_WORKER_TOOLS).not.toContain("create_attack_surface_report");
  });

  it("lets the orchestrator message, stop and read the workers it runs", () => {
    expect(GENERALIZED_ATTACK_SURFACE_TOOLS).toEqual(
      expect.arrayContaining([
        "send_message",
        "stop_agent",
        "list_sessions",
        "read_session",
        "search_sessions",
        "command_job",
      ]),
    );
    expect(RECON_WORKER_TOOLS).toContain("command_job");
    expect(RECON_WORKER_TOOLS).not.toContain("send_message");
    expect(RECON_WORKER_TOOLS).not.toContain("stop_agent");
  });

  it("tells the orchestrator to run workers in the background and answer them", () => {
    for (const rule of [
      "Run workers in the background with wait: false and keep working; each worker's completion arrives as a message carrying its result, so do not sleep or poll for it.",
      "A worker may ask you a question and wait: answer it with send_message to that worker, stop a worker that has gone off track with stop_agent, and run slow commands with background: true rather than sleeping or polling.",
      "Wait for every background worker's completion before you finalize",
    ]) {
      expect(GENERALIZED_ATTACK_SURFACE_SYSTEM_PROMPT).toContain(rule);
    }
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
    expect(tools).toEqual([
      ...GENERALIZED_ATTACK_SURFACE_TOOLS,
      "create_task",
      "update_task",
      "list_tasks",
    ]);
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
    expect(tools).toEqual([
      ...RECON_WORKER_TOOLS,
      "create_task",
      "update_task",
      "list_tasks",
      "send_message",
    ]);
    expect(tools).not.toContain("spawn_recon_agent");
    expect(tools).not.toContain("stop_agent");
  });

  it("can ask its parent a question", () => {
    expect(RECON_WORKER_SYSTEM_PROMPT).toContain(
      "If you are blocked on something only your parent can answer, send_message it a short question and wait for the reply. Ask rarely; prefer finishing your goal.",
    );
  });

  it("honors excludeTools", () => {
    const { tools } = rosterOf(reconWorkerConfig, {
      goal: "g",
      excludeTools: ["browser_navigate", "http_request"],
    });
    expect(tools).not.toContain("browser_navigate");
    expect(tools).not.toContain("http_request");
    expect(tools).toContain("grep");
  });
});
