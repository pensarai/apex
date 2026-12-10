import { stepCountIs } from "ai";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import { RECON_WORKER_TOOLS } from "../attack-surface/reconToolset";
import {
  AgentSpawnError,
  nativeAgentDefinition,
  resolveNamedAgent,
} from "../harness/agentSpawn";
import type { SpecializedAgentInput } from "../harness/types";
import { apexRegistries } from "../registry";
import { spawnAgent } from "../tools/spawnAgent";
import type { ToolContext } from "../tools/types";
import { codeAgentConfig } from "./code-agent/config";
import { CODE_AGENT_EXTERNAL_SYSTEM_PROMPT } from "./code-agent/prompts";
import { generalizedAttackSurfaceConfig } from "./generalized-attack-surface/config";
import { reconWorkerConfig } from "./recon-worker/config";
import { siemTriageConfig } from "./siem-triage/config";

const opts = (extra: Record<string, unknown> = {}) =>
  ({
    model: "m",
    session: { id: "s", rootPath: "/tmp", targets: [] },
    ...extra,
  }) as unknown as SpecializedAgentInput;

function build(
  config: Parameters<typeof nativeAgentDefinition>[0],
  input: unknown,
  task: string,
  run: SpecializedAgentInput = opts(),
) {
  const definition = nativeAgentDefinition(config, input, task);
  const state = definition.createState?.(run) as never;
  return {
    system: definition.system?.(run, state),
    prompt: definition.prompt(run, state),
    tools: definition.activeTools(run, state),
    schema: definition.responseSchema?.(run, state),
    stops: definition.stopWhen?.(run, state),
  };
}

describe("spawning by name", () => {
  it("runs code-agent and recon-worker as native configs with their typed input", () => {
    const code = resolveNamedAgent(apexRegistries.agents, {
      type: "agent",
      agent: "code-agent",
      task: "List routes.",
      input: { codebasePath: "/repo" },
    });
    expect(code.legacySpec).toBeUndefined();
    expect(code.input).toEqual({ codebasePath: "/repo" });
    expect(code.connectors).toBe("none");

    const recon = resolveNamedAgent(apexRegistries.agents, {
      type: "agent",
      agent: "recon-worker",
      task: "Map it.",
      input: { target: "https://a.test" },
    });
    expect(recon.legacySpec).toBeUndefined();
    expect(recon.target).toBe("https://a.test");
    expect(recon.connectors).toBe("inherit");
  });

  it("keeps a recon worker's tool exclusions", () => {
    const excluded = RECON_WORKER_TOOLS[0];
    const recon = resolveNamedAgent(apexRegistries.agents, {
      type: "agent",
      agent: "recon-worker",
      task: "Map it.",
      input: { target: "https://a.test", excludeTools: [excluded] },
    });
    expect(recon.input).toMatchObject({ excludeTools: [excluded] });
    expect(
      build(reconWorkerConfig, recon.input, "Map it.").tools,
    ).not.toContain(excluded);
  });

  it("takes generalized recon's target as input, and rejects a spawn without one before setup", () => {
    const resolved = resolveNamedAgent(apexRegistries.agents, {
      type: "agent",
      agent: "generalized-attack-surface",
      task: "Map it.",
      input: { target: "https://a.test" },
    });
    expect(resolved.target).toBe("https://a.test");
    expect(() =>
      resolveNamedAgent(apexRegistries.agents, {
        type: "agent",
        agent: "generalized-attack-surface",
        task: "Map it.",
      }),
    ).toThrow(AgentSpawnError);
  });

  it("offers SIEM triage and generalized recon to spawn_agent with JSON input", () => {
    const tool = spawnAgent({
      session: { id: "s", rootPath: "/tmp", targets: [] },
      spawnableAgents: [siemTriageConfig, generalizedAttackSurfaceConfig],
    } as unknown as ToolContext);
    expect(tool.description).toContain("- siem-triage: Triages one SIEM alert");
    expect(tool.description).toContain('"provider"');
    const siem = resolveNamedAgent(apexRegistries.agents, {
      type: "agent",
      agent: "siem-triage",
      task: "Triage it.",
      input: { alert: { provider: "datadog", title: "Impossible travel" } },
    });
    expect(siem.input).toEqual({
      alert: { provider: "datadog", title: "Impossible travel" },
    });
  });
});

describe("code-agent config", () => {
  const input = { codebasePath: "/repo", objective: "List routes." };

  it("takes the system prompt from the input, else from the finding policy", () => {
    expect(build(codeAgentConfig, input, "").system).not.toBe(
      CODE_AGENT_EXTERNAL_SYSTEM_PROMPT,
    );
    expect(
      build(codeAgentConfig, input, "", opts({ findingPolicy: "external" }))
        .system,
    ).toBe(CODE_AGENT_EXTERNAL_SYSTEM_PROMPT);
    expect(
      build(
        codeAgentConfig,
        { ...input, system: "Mine" },
        "",
        opts({ findingPolicy: "external" }),
      ).system,
    ).toBe("Mine");
  });

  it("adds the response tool only with a schema, and never report_error", () => {
    const responseSchema = z.object({ a: z.string() });
    const plain = build(codeAgentConfig, input, "");
    const structured = build(codeAgentConfig, { ...input, responseSchema }, "");
    expect(plain.tools).not.toContain("response");
    expect(plain.schema).toBeUndefined();
    expect(structured.tools.at(-1)).toBe("response");
    expect(structured.tools).not.toContain("report_error");
    expect(structured.schema).toBe(responseSchema);
  });

  it("keeps the caller's stop condition instead of the 10000-step cap", () => {
    const stopWhen = stepCountIs(3);
    expect(build(codeAgentConfig, input, "").stops).toHaveLength(1);
    expect(build(codeAgentConfig, { ...input, stopWhen }, "").stops).toEqual([
      stopWhen,
    ]);
  });

  it("takes the objective from a spawn's task", () => {
    expect(
      build(codeAgentConfig, { codebasePath: "/repo" }, "Do it.").prompt,
    ).toBe(`# Objective

Do it.

## Codebase
- **Path:** /repo

Begin now. Orient yourself in the codebase, then accomplish the objective.`);
  });
});

describe("recon-worker config", () => {
  it("takes the goal from a spawn's task and stops on the step cap", () => {
    const built = build(
      reconWorkerConfig,
      { target: "https://a.test" },
      "Map.",
    );
    expect(built.prompt.startsWith("# Goal\n\nMap.")).toBe(true);
    expect(built.prompt).toContain("## Target\n- https://a.test");
    expect(built.stops).toHaveLength(1);
  });
});
