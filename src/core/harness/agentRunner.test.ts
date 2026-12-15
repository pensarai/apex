// The runner must build what today's construction paths build: the in-process
// spawner and startPentestLead.
// AgentRuntime is replaced with a recorder, so both sides are compared by the
// definition and options they hand it.

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tool } from "ai";
import { afterAll, describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { pentestLeadConfig } from "../agents/pentest-lead/config";
import { pentestWorkerConfig } from "../agents/pentest-worker/config";
import {
  apexRegistries,
  defineAgentConfig,
  extendRegistries,
} from "../registry";
import type { SessionInfo } from "../session";
import { SkillsRegistry } from "../skills/registry";
import { createAgentFromConfig } from "./agentRunner";
import { AgentRuntime } from "./agentRuntime";
import { nativeAgentDefinition } from "./agentSpawn";
import type { SpecializedAgentInput } from "./types";

type AnyAgentDefinition = ReturnType<typeof nativeAgentDefinition>;

type Construction = { definition: AnyAgentDefinition; opts: unknown };

const constructed = vi.hoisted(() => [] as Construction[]);
vi.mock("./agentRuntime", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./agentRuntime")>()),
  AgentRuntime: class {
    drained = Promise.resolve();
    constructor(definition: AnyAgentDefinition, opts: unknown) {
      constructed.push({ definition, opts });
    }
    consume() {
      return Promise.resolve("done");
    }
  },
}));

const root = mkdtempSync(join(tmpdir(), "apex-agent-runner-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));

const target = "https://app.example.test";

function session(): SessionInfo {
  return {
    id: "ses_runner",
    version: "1",
    targets: [target],
    time: { created: 0, updated: 0 },
    rootPath: root,
    logsPath: join(root, "logs"),
    findingsPath: join(root, "findings"),
    scratchpadPath: join(root, "scratchpad"),
    pocsPath: join(root, "pocs"),
    config: {},
  };
}

function runtime(
  extra: Partial<SpecializedAgentInput> = {},
): SpecializedAgentInput {
  return {
    model: "test-model",
    session: session(),
    subagentId: "child-1",
    ...extra,
  };
}

/** Records one construction and returns what was handed to AgentRuntime. */
function record(build: () => unknown): Construction {
  constructed.length = 0;
  build();
  expect(constructed).toHaveLength(1);
  return constructed[0] as Construction;
}

/** What a definition's builders produce for one set of options. */
function built(definition: AnyAgentDefinition, options: unknown) {
  const opts = options as SpecializedAgentInput;
  const state = definition.createState?.(opts) as Parameters<
    AnyAgentDefinition["prompt"]
  >[1];
  return {
    name: definition.name,
    role: definition.role,
    system: definition.system?.(opts, state),
    prompt: definition.prompt(opts, state),
    activeTools: definition.activeTools(opts, state),
    responseSchema: definition.responseSchema?.(opts, state),
    recoverIncompleteResponse: definition.recoverIncompleteResponse,
    extraTools: Object.keys(definition.extraTools?.(opts, state) ?? {}),
    stopWhen: [definition.stopWhen?.(opts, state) ?? []].flat().length,
    target: definition.target?.(opts, state),
    browserEngine: definition.browserEngine?.(opts, state),
    agentCwd: definition.agentCwd?.(opts, state),
    fileWorkspaceRoot: definition.fileWorkspaceRoot?.(opts, state),
  };
}

const workerInput = {
  target: `${target}/api/items`,
  objective: "Test item lookup for IDOR.",
};

describe("createAgentFromConfig: native configs", () => {
  it("builds what the in-process spawner builds for a spawn by name", () => {
    const agents = apexRegistries.agents;
    const config = agents.get("pentest-worker");
    const opts = runtime();

    const ours = record(() =>
      createAgentFromConfig(config, workerInput, {
        ...opts,
        task: "Focus on the id parameter.",
        agents,
      }),
    );
    // The spawner's construction before it moved onto the runner.
    const today = record(
      () =>
        new AgentRuntime(
          nativeAgentDefinition(
            pentestWorkerConfig,
            workerInput,
            "Focus on the id parameter.",
          ),
          {
            ...opts,
            // A worker has no children, so no copy of itself either.
            spawnableAgents: [],
            subagentDepth: { depth: 0, maxDepth: 2 },
          },
        ),
    );

    expect(ours.opts).toEqual(today.opts);
    expect(built(ours.definition, ours.opts)).toEqual(
      built(today.definition, today.opts),
    );
  });

  it("builds what startPentestLead built, children and caller extra tools included", () => {
    const leadInput = { target, objectives: ["Test /api/items."] };
    const opts = runtime({
      extraTools: {
        read_source: tool({
          description: "Reads a source file",
          inputSchema: z.object({ path: z.string() }),
        }),
      },
    });

    const ours = record(() =>
      createAgentFromConfig(pentestLeadConfig, leadInput, opts),
    );
    const definition = nativeAgentDefinition(pentestLeadConfig, leadInput, "");
    const today = record(
      () =>
        new AgentRuntime(
          {
            ...definition,
            activeTools: (o, state) => [
              ...definition.activeTools(o, state),
              ...Object.keys(o.extraTools ?? {}),
            ],
          },
          {
            ...opts,
            // Its children, then a copy of itself.
            spawnableAgents: [
              ...(pentestLeadConfig.agents ?? []).map((name) =>
                apexRegistries.agents.get(name),
              ),
              pentestLeadConfig,
            ],
            subagentDepth: { depth: 0, maxDepth: 1 },
          },
        ),
    );

    expect(ours.opts).toEqual(today.opts);
    const ourTools = built(ours.definition, ours.opts);
    expect(ourTools).toEqual(built(today.definition, today.opts));
    expect(ourTools.activeTools).toContain("read_source");
    expect(ourTools.activeTools).toContain("spawn_agent");
  });

  it("resolves children in the registry the host passes, and offers a copy of the agent itself", () => {
    const host = defineAgentConfig<{
      tool: string;
      skill: string;
      agent: string;
      toolset: never;
    }>({
      name: "host-lead",
      description: "A host agent that runs Apex's worker.",
      tools: [],
      skills: [],
      agents: ["pentest-worker"],
      prompt: { system: "You lead." },
      limits: { steps: 5 },
    });
    const agents = extendRegistries(
      apexRegistries,
      { agents: [host] },
      "console",
    ).agents;

    const { opts } = record(() =>
      createAgentFromConfig(agents.get("host-lead"), undefined, {
        ...runtime(),
        agents,
      }),
    );
    expect(
      (opts as SpecializedAgentInput).spawnableAgents?.map((a) => a.name),
    ).toEqual(["pentest-worker", "host-lead"]);
  });

  it("passes the host's skill reader to the agent, which then offers read_skill", () => {
    const skillsRegistry = new SkillsRegistry();
    const { opts } = record(() =>
      createAgentFromConfig(
        pentestLeadConfig,
        { target, objectives: [] },
        runtime({ skillsRegistry }),
      ),
    );
    expect((opts as SpecializedAgentInput).skillsRegistry).toBe(skillsRegistry);
    expect(pentestLeadConfig.tools).toContain("read_skill");
  });

  it("lists the available skills in the system prompt of an agent that can read them", () => {
    const skillsRegistry = {
      buildCatalog: () =>
        "<available_skills>pensar-attack-surface</available_skills>",
    } as unknown as SkillsRegistry;
    const opts = {
      ...runtime({ skillsRegistry }),
      target,
    } as SpecializedAgentInput;
    const systemFor = (config: typeof pentestLeadConfig, input: unknown) => {
      const definition = nativeAgentDefinition(config, input, "");
      return definition.system?.(opts, definition.createState?.(opts) as never);
    };
    expect(systemFor(pentestLeadConfig, { target, objectives: [] })).toContain(
      "<available_skills>pensar-attack-surface</available_skills>",
    );
    const noSkills = defineAgentConfig({
      ...pentestLeadConfig,
      name: "no-skills",
      tools: ["http_request"],
    } as never);
    expect(
      systemFor(noSkills as never, { target, objectives: [] }),
    ).not.toContain("<available_skills>");
  });

  it("runs a host-only child from the host's registry when no spawner is passed", async () => {
    type HostNames = {
      tool: string;
      skill: string;
      agent: string;
      toolset: never;
    };
    const summarizer = defineAgentConfig<HostNames>({
      name: "log-summarizer",
      description: "Summarizes a log excerpt.",
      tools: [],
      skills: [],
      prompt: { system: "You summarize." },
      limits: { steps: 1 },
    });
    const lead = defineAgentConfig<HostNames>({
      name: "incident-lead",
      description: "Leads an incident review.",
      tools: [],
      skills: [],
      agents: ["log-summarizer"],
      prompt: { system: "You lead." },
      limits: { steps: 1 },
    });
    const agents = extendRegistries(
      apexRegistries,
      { agents: [lead, summarizer] },
      "console",
    ).agents;

    const { opts } = record(() =>
      createAgentFromConfig(agents.get("incident-lead"), undefined, {
        ...runtime(),
        agents,
      }),
    );
    const spawner = (opts as SpecializedAgentInput).subagentSpawner;
    constructed.length = 0;
    await expect(
      spawner?.spawn({
        spec: { type: "agent", agent: "log-summarizer", task: "Summarize." },
        runtime: runtime(),
      }),
    ).resolves.toBe("done");
    expect(constructed.map((c) => c.definition.name)).toEqual([
      "log-summarizer",
    ]);
  });

  it("hands the host's run context to the prompt", () => {
    const config = defineAgentConfig({
      name: "context-reader",
      description: "Reads a host field from its run context.",
      tools: [],
      skills: [],
      prompt: {
        system: "You read.",
        task: (_input: unknown, run) =>
          `tenant ${(run as { tenant?: string } | undefined)?.tenant}`,
      },
      limits: { steps: 1 },
    });

    const { definition, opts } = record(() =>
      createAgentFromConfig(config, undefined, {
        ...runtime(),
        task: "Then stop.",
        extendRun: (run) => ({ ...run, tenant: "acme" }) as typeof run,
      }),
    );
    expect(built(definition, opts).prompt).toBe("tenant acme\n\nThen stop.");
  });
});
