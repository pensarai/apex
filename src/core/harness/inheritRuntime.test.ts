import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { LanguageModelMiddleware } from "ai";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// Each mocked child entrypoint records the input the spawner built for it.
const mocks = vi.hoisted(() => ({
  childInputs: {} as Record<string, Record<string, unknown>>,
  workflowHooks: {} as Record<string, Record<string, unknown>>,
}));

function recordChild(type: string) {
  return class {
    drained = Promise.resolve();
    constructor(input: Record<string, unknown>) {
      mocks.childInputs[type] = input;
    }
    async consume() {
      return {};
    }
  };
}

vi.mock("../agents/specialized/pentest/agent", () => ({
  TargetedPentestAgent: recordChild("pentest"),
}));
vi.mock("../agents/specialized/codeAgent/agent", () => ({
  CodeAgent: recordChild("code"),
}));
vi.mock("../agents/specialized/reconWorker/agent", () => ({
  ReconWorkerAgent: recordChild("recon-worker"),
}));
vi.mock("../agents/specialized/whiteboxAttackSurface", () => ({
  WhiteboxAttackSurfaceAgent: recordChild("whitebox-attack-surface"),
}));
vi.mock("../agents/specialized/attackSurface/blackboxAgent", () => ({
  BlackboxAttackSurfaceAgent: recordChild("blackbox-attack-surface"),
}));
vi.mock("../agents/specialized/authenticationAgent/agent", () => ({
  runAuthenticationAgent: async (input: Record<string, unknown>) => {
    mocks.childInputs.authentication = input;
    return { success: false };
  },
}));
vi.mock("../agents/specialized/findingJudge", () => ({
  judgeFinding: async (_input: unknown, ctx: Record<string, unknown>) => {
    mocks.childInputs["finding-judge"] = ctx;
    return {};
  },
}));
vi.mock("../workflows/pentest", () => ({
  DEFAULT_CONCURRENCY: 1,
  runPentestSwarm: async (opts: { hooks: Record<string, unknown> }) => {
    mocks.workflowHooks.swarm = opts.hooks;
    return [];
  },
  runPentestWorkflow: async (opts: { hooks: Record<string, unknown> }) => {
    mocks.workflowHooks.workflow = opts.hooks;
    throw new Error("stop after capture");
  },
}));

import { runAppEndpointDocumentation } from "../agents/specialized/whiteboxAttackSurface/endpointDocumentationAgent";
import type { AIModel, UsageRecorder } from "../ai";
import type { SessionInfo } from "../session";
import { LocalBackends } from "../tools/backends/local";
import type { ToolBackends } from "../tools/backends/types";
import { delegateAuth } from "../tools/delegateAuth";
import { documentVulnerability } from "../tools/documentFinding";
import { PerCommandShell } from "../tools/perCommandShell";
import { runAttackSurface } from "../tools/runAttackSurface";
import { runPentestWorkflow } from "../tools/runPentestWorkflow";
import { spawnCodingAgent } from "../tools/spawnCodingAgent";
import { spawnPentestAgent } from "../tools/spawnPentestAgent";
import { spawnPentestSwarm } from "../tools/spawnPentestSwarm";
import { spawnReconAgent } from "../tools/spawnReconAgent";
import { generateThreatModelForEndpoint } from "../tools/threatModelGenerator";
import type { ToolContext } from "../tools/types";
import {
  type InheritedRuntime,
  type InheritedRuntimeKey,
  inheritRuntime,
} from "./inheritRuntime";
import {
  inProcessSubagentSpawner,
  type SpawnRuntime,
  type SubagentSpawner,
  type SubagentSpec,
  type SubagentType,
} from "./subagentSpawner";
import type { StreamIdFactory } from "./types";

const INHERITED_KEYS = Object.keys(inheritRuntime({})) as InheritedRuntimeKey[];

// Only identity is asserted, so most sentinels need no real shape.
function sentinels(backends?: ToolBackends): InheritedRuntime {
  return {
    backends: backends ?? ({ __sentinel: "backends" } as never),
    display: ":12",
    languageModelMiddleware: {
      __sentinel: "mw",
    } as unknown as LanguageModelMiddleware,
    toolProtocol: "schema-code",
    usageRecorder: { __sentinel: "usage" } as unknown as UsageRecorder,
    toolExecutionContext: { run: (_call, execute) => execute() },
    streamIdFactory: (() => "sid") as unknown as StreamIdFactory,
    connectorTools: {
      list: async () => [],
      invoke: async () => ({ output: null }),
    },
  };
}

function expectInherited(
  received: Partial<Record<InheritedRuntimeKey, unknown>> | undefined,
  expected: InheritedRuntime,
  { except }: { except?: InheritedRuntimeKey } = {},
) {
  expect(received).toBeDefined();
  for (const key of INHERITED_KEYS) {
    expect(received?.[key], key).toBe(
      key === except ? undefined : expected[key],
    );
  }
}

/** Records each child's runtime, then fails the spawn so the tool returns early. */
function recordingSpawner() {
  const runtimes: SpawnRuntime[] = [];
  const spawner: SubagentSpawner = {
    spawn: async (opts) => {
      runtimes.push(opts.runtime);
      throw new Error("stop after capture");
    },
    spawnMany: (items, worker) =>
      Promise.all(items.map((item, index) => worker(item, index))),
  };
  return { spawner, runtimes };
}

const session = {
  id: "ses_parent",
  rootPath: "/unused",
  findingsPath: "/unused/findings",
  targets: ["https://example.com"],
} as unknown as SessionInfo;

function toolContext(
  spawner: SubagentSpawner,
  inherited: InheritedRuntime,
  extra: Partial<ToolContext> = {},
): ToolContext {
  return {
    session,
    agentCwd: "/unused",
    model: "test-model" as AIModel,
    target: "https://example.com",
    findingsRegistry: {} as never,
    subagentSpawner: spawner,
    ...inherited,
    ...extra,
  } as ToolContext;
}

async function execute(
  built: { execute?: (input: never, options: never) => unknown },
  input: Record<string, unknown>,
) {
  try {
    await built.execute?.(
      { toolCallDescription: "test", ...input } as never,
      { toolCallId: "call", messages: [] } as never,
    );
  } catch {
    // The recording spawner stops each tool once the child runtime is captured.
  }
}

afterEach(() => {
  mocks.childInputs = {};
  mocks.workflowHooks = {};
});

describe("spawn tools build the child runtime with inheritRuntime", () => {
  const cases: Array<
    [string, (ctx: ToolContext) => Promise<void> | Promise<unknown>]
  > = [
    [
      "spawn_recon_agent",
      (ctx) =>
        execute(spawnReconAgent(ctx), { tasks: [{ name: "r", goal: "g" }] }),
    ],
    [
      "spawn_coding_agent",
      (ctx) =>
        execute(spawnCodingAgent(ctx), {
          tasks: [{ name: "c", codebasePath: "/unused", objective: "o" }],
        }),
    ],
    [
      "delegate_auth",
      (ctx) => execute(delegateAuth(ctx), { target: "https://example.com" }),
    ],
    [
      "run_attack_surface (whitebox)",
      (ctx) =>
        execute(runAttackSurface(ctx), {
          target: "https://example.com",
          cwd: "/unused",
        }),
    ],
    [
      "run_attack_surface (blackbox)",
      (ctx) =>
        execute(runAttackSurface(ctx), { target: "https://example.com" }),
    ],
    [
      "spawn_pentest_agent",
      (ctx) =>
        execute(spawnPentestAgent(ctx), {
          name: "w",
          target: "https://example.com/api",
          objectives: ["test"],
        }),
    ],
    [
      "threat model generator",
      (ctx) =>
        generateThreatModelForEndpoint(ctx, {
          appName: "app",
          routePath: "/r",
          description: "d",
        }),
    ],
  ];

  it.each(cases)("%s", async (_name, run) => {
    const { spawner, runtimes } = recordingSpawner();
    const inherited = sentinels();
    await run(toolContext(spawner, inherited));
    expect(runtimes).toHaveLength(1);
    expectInherited(runtimes[0], inherited);
  });

  it.each([
    [
      "spawn_pentest_swarm",
      "swarm",
      (ctx: ToolContext) =>
        execute(spawnPentestSwarm(ctx), {
          targets: [{ target: "https://example.com", objective: "o" }],
        }),
    ],
    [
      "run_pentest_workflow",
      "workflow",
      (ctx: ToolContext) =>
        execute(runPentestWorkflow(ctx), { target: "https://example.com" }),
    ],
  ])("%s hands the workflow the inherited hooks", async (_name, key, run) => {
    const inherited = sentinels();
    await run(toolContext(recordingSpawner().spawner, inherited));
    expectInherited(mocks.workflowHooks[key], inherited);
  });

  it("endpoint documentation fan-out inherits everything but the tool protocol", async () => {
    const { spawner, runtimes } = recordingSpawner();
    const inherited = sentinels();
    await runAppEndpointDocumentation({
      codebasePath: "/unused",
      app: {
        name: "api",
        framework: "express",
        description: "d",
        location: ".",
        type: "api",
      },
      endpoints: [
        {
          method: ["GET"],
          kind: "api",
          path: "/r",
          handler: "h",
          file: "r.ts",
          line: 1,
          framework: "express",
          auth: [],
          internal: false,
        },
      ],
      frameworks: ["express"],
      model: "test-model",
      session,
      subagentSpawner: spawner,
      hooks: inherited,
    }).catch(() => {});
    expect(runtimes).toHaveLength(1);
    expectInherited(runtimes[0], inherited, {
      except: "toolProtocol",
    });
  });
});

describe("document_vulnerability builds the judge runtime with inheritRuntime", () => {
  let rootPath: string;
  let shell: PerCommandShell;

  beforeEach(() => {
    rootPath = mkdtempSync(join(tmpdir(), "apex-inherit-runtime-"));
    for (const dir of ["pocs", "findings", "logs"])
      mkdirSync(join(rootPath, dir), { recursive: true });
    shell = new PerCommandShell({ cwd: rootPath });
  });

  afterEach(() => {
    shell.dispose();
    rmSync(rootPath, { recursive: true, force: true });
  });

  it("forwards every inherited field to the finding judge", async () => {
    const { spawner, runtimes } = recordingSpawner();
    const base = toolContext(spawner, sentinels(), {
      session: {
        id: "ses_parent",
        rootPath,
        pocsPath: join(rootPath, "pocs"),
        findingsPath: join(rootPath, "findings"),
        logsPath: join(rootPath, "logs"),
        targets: ["https://example.com"],
        config: {},
      } as unknown as SessionInfo,
      agentCwd: rootPath,
      findingsRegistry: undefined,
      commandShell: shell,
    });
    // The PoC runs before the judge spawns, so backends must work.
    const inherited = sentinels(LocalBackends(base));
    await execute(documentVulnerability({ ...base, ...inherited }), {
      title: "Exposed Admin Data",
      description: "Admin data is exposed without authorization.",
      impact: "An attacker can read sensitive admin data.",
      evidence: "PoC output showed admin data.",
      materiality: {
        exploitPath: "Unauthenticated request to /admin returns data.",
        securityImpact: "An attacker can read non-public admin data.",
        affectedAssetOrAbusePath: "Non-public admin data exposure.",
        falsePositiveRationale: "The endpoint is not intentionally public.",
      },
      endpoint: "https://example.com/admin",
      remediation: "Require authorization.",
      vulnerabilityClass: "missing-authentication",
      pocName: "admin_data",
      pocType: "bash",
      pocContent: 'echo "admin data leaked"\nexit 0',
      pocDescription: "Prints leaked data.",
      credentialIds: [],
    });
    expect(runtimes).toHaveLength(1);
    expectInherited(runtimes[0], inherited);
  });
});

describe("child runners pass the inherited runtime to every child type", () => {
  const specs: { [T in SubagentType]: Extract<SubagentSpec, { type: T }> } = {
    pentest: { type: "pentest", target: "https://example.com", objectives: [] },
    code: { type: "code", codebasePath: "/unused", objective: "o" },
    "recon-worker": { type: "recon-worker", goal: "g" },
    "whitebox-attack-surface": {
      type: "whitebox-attack-surface",
      codebasePath: "/unused",
    },
    "blackbox-attack-surface": {
      type: "blackbox-attack-surface",
      target: "https://example.com",
    },
    authentication: { type: "authentication", target: "https://example.com" },
    "finding-judge": {
      type: "finding-judge",
      judgeInput: {} as never,
      target: "https://example.com",
    },
  };

  it.each(Object.values(specs))("$type", async (spec) => {
    const inherited = sentinels();
    const sandbox = { type: "linux", execute: vi.fn() } as const;
    await inProcessSubagentSpawner.spawn({
      spec,
      runtime: {
        session,
        model: "test-model" as AIModel,
        sandbox,
        ...inherited,
      },
      subagentId: `${spec.type}-child`,
      connectorTools: "inherit",
    });
    const child = mocks.childInputs[spec.type];
    expectInherited(child, inherited);
    expect(child?.sandbox).toBe(sandbox);
  });

  const inheritsByDefault: { [T in SubagentType]: boolean } = {
    pentest: true,
    "recon-worker": true,
    "whitebox-attack-surface": true,
    "blackbox-attack-surface": true,
    code: false,
    authentication: false,
    "finding-judge": false,
  };

  it.each(
    Object.values(specs),
  )("$type gets the connector tools its role needs when the spawn doesn't choose", async (spec) => {
    const inherited = sentinels();
    await inProcessSubagentSpawner.spawn({
      spec,
      runtime: { session, model: "test-model" as AIModel, ...inherited },
      subagentId: `${spec.type}-child`,
    });
    expectInherited(
      mocks.childInputs[spec.type],
      inherited,
      inheritsByDefault[spec.type] ? {} : { except: "connectorTools" },
    );
  });

  it.each(
    Object.values(specs),
  )("$type gets no connector tools when the spawn selects none", async (spec) => {
    const inherited = sentinels();
    await inProcessSubagentSpawner.spawn({
      spec,
      runtime: { session, model: "test-model" as AIModel, ...inherited },
      subagentId: `${spec.type}-child`,
      connectorTools: "none",
    });
    expectInherited(mocks.childInputs[spec.type], inherited, {
      except: "connectorTools",
    });
  });

  it("narrows a child to a subset and closes only the provider select made", async () => {
    const parentClose = vi.fn(async () => {});
    const childClose = vi.fn(async () => {});
    const specsListed = [
      {
        connector: "tickets",
        connectionId: "conn_1",
        name: "search",
        description: "Search tickets",
        inputSchema: { type: "object" },
        readOnly: true,
      },
      {
        connector: "tickets",
        connectionId: "conn_1",
        name: "comment",
        description: "Comment on a ticket",
        inputSchema: { type: "object" },
        readOnly: false,
      },
    ];
    const child = {
      // A host select that ignores the names must still narrow.
      list: async () => specsListed,
      invoke: async () => ({ output: "ok" }),
      close: childClose,
    };
    const parent = {
      list: async () => specsListed,
      invoke: async () => ({ output: "ok" }),
      select: vi.fn(() => child),
      close: parentClose,
    };
    await inProcessSubagentSpawner.spawn({
      spec: specs.code,
      runtime: {
        session,
        model: "test-model" as AIModel,
        ...sentinels(),
        connectorTools: parent,
      },
      subagentId: "code-child",
      connectorTools: { tools: ["cx_tickets__search"] },
    });
    const received = mocks.childInputs.code?.connectorTools as {
      list(): Promise<Array<{ name: string }>>;
    };
    expect(parent.select).toHaveBeenCalledWith(["cx_tickets__search"]);
    expect((await received.list()).map((spec) => spec.name)).toEqual([
      "search",
    ]);
    expect(childClose).toHaveBeenCalledOnce();
    expect(parentClose).not.toHaveBeenCalled();
  });
});
