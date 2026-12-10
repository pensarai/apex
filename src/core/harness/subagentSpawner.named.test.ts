import { describe, expect, it, vi } from "vitest";

const built: Array<{
  agent: string;
  input: unknown;
  props: Record<string, unknown>;
}> = [];

vi.mock("./agentRunner", () => ({
  createAgentFromConfig: (
    config: { name: string },
    input: unknown,
    props: Record<string, unknown>,
  ) => {
    built.push({ agent: config.name, input, props });
    return {
      drained: Promise.resolve(),
      consume: async () => ({ findings: [], objectiveResults: [] }),
    };
  },
}));

import { APEX_AGENTS } from "../agents";
import type { ConnectorToolProvider } from "../connectors";
import type { FindingsRegistry } from "../findings/registry";
import type { SessionInfo } from "../session";
import type { PlaywrightMcpSession } from "../tools";
import {
  createInProcessSubagentSpawner,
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

async function build(
  spec: SubagentSpec,
  extraRuntime: Partial<SpawnRuntime> = {},
) {
  built.length = 0;
  const result = await inProcessSubagentSpawner.spawn({
    spec,
    runtime: { ...runtime, ...extraRuntime },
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
  it("builds a pentest worker from its config, with the task and the run's live objects", async () => {
    const findingsRegistry = {} as FindingsRegistry;
    const named = await build(
      {
        type: "agent",
        agent: "targeted-pentest-worker",
        task: "Test for IDOR.",
        input: {
          target: "https://app.example.test/api/users/1",
          context: "Signed in as a regular user.",
        },
      },
      { findingsRegistry },
    );
    expect(built[0]?.agent).toBe("targeted-pentest-worker");
    expect(built[0]?.input).toEqual({
      target: "https://app.example.test/api/users/1",
      context: "Signed in as a regular user.",
    });
    expect(named.props).toMatchObject({
      task: "Test for IDOR.",
      findingsRegistry,
      subagentId: "ses_child",
      subagentName: "child",
    });
    expect(named.props.connectorTools).toBe(connectors);
  });

  it("reattaches the browser its scope owns for a pentest worker spawned by name, unless the run shares one", async () => {
    const owned = { id: "owned" } as unknown as PlaywrightMcpSession;
    const shared = { id: "shared" } as unknown as PlaywrightMcpSession;
    const forChild = vi.fn(() => owned);
    const spawner = createInProcessSubagentSpawner({ browser: { forChild } });
    const spawn = (agent: string, browserSession?: PlaywrightMcpSession) =>
      spawner.spawn({
        spec: {
          type: "agent",
          agent,
          task: "Test.",
          input: { target: "https://app.example.test/" },
        } as SubagentSpec,
        runtime: { ...runtime, browserSession },
        subagentId: "ses_child",
        subagentName: "child",
      });

    built.length = 0;
    await spawn("targeted-pentest-worker");
    expect(built[0]?.props.browserSession).toBe(owned);
    expect(forChild).toHaveBeenCalledWith({
      subagentId: "ses_child",
      subagentName: "child",
    });

    forChild.mockClear();
    built.length = 0;
    await spawn("targeted-pentest-worker", shared);
    expect(built[0]?.props.browserSession).toBe(shared);
    expect(forChild).not.toHaveBeenCalled();
  });

  it("refuses a native agent spawned without the input it needs", async () => {
    await expect(
      inProcessSubagentSpawner.spawn({
        spec: { type: "agent", agent: "finding-judge", task: "Judge it." },
        runtime,
      }),
    ).rejects.toThrow('Invalid input for agent "finding-judge"');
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
