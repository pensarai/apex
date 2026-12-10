import { describe, expect, it, vi } from "vitest";

const built: Array<{ agent: string; props: Record<string, unknown> }> = [];

vi.mock("../agents/specialized/codeAgent/agent", async (importOriginal) => ({
  ...(await importOriginal<object>()),
  CodeAgent: class {
    drained = Promise.resolve();
    constructor(props: Record<string, unknown>) {
      built.push({ agent: "code", props });
    }
    async consume() {
      return { text: "routes listed" };
    }
  },
}));

vi.mock("../agents/specialized/pentest/agent", async (importOriginal) => ({
  ...(await importOriginal<object>()),
  TargetedPentestAgent: class {
    drained = Promise.resolve();
    constructor(props: Record<string, unknown>) {
      built.push({ agent: "pentest", props });
    }
    async consume() {
      return { findings: [], objectiveResults: [] };
    }
  },
}));

import { APEX_AGENTS } from "../agents";
import type { ConnectorToolProvider } from "../connectors";
import type { SessionInfo } from "../session";
import {
  defaultConnectorToolSelection,
  inProcessSubagentSpawner,
  type SpawnRuntime,
  type SubagentSpec,
  type SubagentType,
} from "./subagentSpawner";

const connectors: ConnectorToolProvider = {
  list: async () => [],
  invoke: async () => ({ output: null }),
};

const runtime: SpawnRuntime = {
  session: { id: "ses_parent", rootPath: "/unused" } as SessionInfo,
  model: "test-model",
  connectorTools: connectors,
  environmentVariables: { TOKEN_NAME: "value" },
};

async function build(spec: SubagentSpec) {
  built.length = 0;
  const result = await inProcessSubagentSpawner.spawn({
    spec,
    runtime,
    subagentId: "ses_child",
    subagentName: "child",
  });
  expect(built).toHaveLength(1);
  // Each spawn gets its own child bus; everything else must match.
  const { eventBus, ...rest } = built[0]?.props ?? {};
  expect(eventBus).toBeDefined();
  return { result, props: rest };
}

describe("spawning a legacy agent by name", () => {
  it("builds the same code agent as the typed spec", async () => {
    const typed = await build({
      type: "code",
      codebasePath: "/repo",
      objective: "List the HTTP routes.",
    });
    const named = await build({
      type: "agent",
      agent: "code-agent",
      task: "List the HTTP routes.",
      input: { codebasePath: "/repo" },
    });
    expect(named).toEqual(typed);
    expect(named.props.connectorTools).toBeUndefined();
  });

  it("builds the same pentest worker as the typed spec", async () => {
    const typed = await build({
      type: "pentest",
      target: "https://app.example.test/api/users/1",
      objectives: ["Test for IDOR."],
      context: "Signed in as a regular user.",
      role: "worker",
    });
    const named = await build({
      type: "agent",
      agent: "targeted-pentest-worker",
      task: "Test for IDOR.",
      input: {
        target: "https://app.example.test/api/users/1",
        context: "Signed in as a regular user.",
      },
    });
    expect(named).toEqual(typed);
    expect(named.props.connectorTools).toBe(connectors);
  });

  it("refuses an agent that only runs as a root", async () => {
    await expect(
      inProcessSubagentSpawner.spawn({
        spec: { type: "agent", agent: "finding-judge", task: "Judge it." },
        runtime,
      }),
    ).rejects.toThrow('Agent "finding-judge" runs only as a root agent');
  });

  it("declares the same connector default on each config as its spec type", () => {
    const types: Record<string, SubagentType> = {
      "targeted-pentest-worker": "pentest",
      "code-agent": "code",
      "recon-worker": "recon-worker",
      "whitebox-attack-surface": "whitebox-attack-surface",
      "blackbox-attack-surface": "blackbox-attack-surface",
      "authentication-agent": "authentication",
      "finding-judge": "finding-judge",
    };
    for (const [name, type] of Object.entries(types)) {
      const config = APEX_AGENTS[name as keyof typeof APEX_AGENTS];
      expect(config.connectors, name).toBe(defaultConnectorToolSelection(type));
    }
  });
});
