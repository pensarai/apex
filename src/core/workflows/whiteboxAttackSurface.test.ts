import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AppInfo } from "../agents/whitebox-attack-surface/types";
import type { AIModel } from "../ai";
import { AgentEventBus } from "../eventBus";
import type { AgentHooks } from "../harness";
import { inheritRuntime } from "../harness/inheritRuntime";
import * as idModule from "../id/id";
import * as surfaceModule from "../integrations/surface";
import type { SessionInfo } from "../session";
import { endpointAssetFileName } from "../tools/endpointAssetFileName";
import * as concurrencyModule from "../utils/concurrency";
import {
  type ConcurrencyRunner,
  inProcessSeams,
  type SessionIdFactory,
  WorkflowLimitExceededError,
} from "./seams";

const mocks = vi.hoisted(() => ({
  errorLog: vi.fn(),
  warnLog: vi.fn(),
  codeAgentInputs: [] as Array<Record<string, unknown>>,
  consumeImpl: null as
    | ((input: Record<string, unknown>) => Promise<unknown>)
    | null,
}));

vi.mock("../logger/structured", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../logger/structured")>();
  return {
    ...actual,
    createLogger: (...args: Parameters<typeof actual.createLogger>) => {
      const logger = actual.createLogger(...args);
      logger.error = mocks.errorLog;
      logger.warn = mocks.warnLog;
      return logger;
    },
  };
});

vi.mock("../harness/agentRunner", () => ({
  createAgentFromConfig: (_config: unknown, input: Record<string, unknown>) =>
    new (class {
      private readonly input: Record<string, unknown>;
      constructor(input: Record<string, unknown>) {
        this.input = input;
        mocks.codeAgentInputs.push(input);
      }
      async consume() {
        if (mocks.consumeImpl) return mocks.consumeImpl(this.input);
        const objective = String(this.input.objective ?? "");
        if (objective.startsWith("# Identify All Applications")) {
          return {
            repoType: "single-app",
            packageManager: "bun",
            apps: [
              {
                name: "web",
                type: "web_application",
                framework: "next",
                description: "test app",
                location: ".",
              },
            ],
          };
        }
        return { summary: "ok" };
      }
    })(input),
}));

import { codeAgentConfig } from "../agents/code-agent/config";
import { createAgentFromConfig } from "../harness/agentRunner";
import type { SubagentSpawner } from "../harness/subagentSpawner";

// Routes children spawned as code-agent through the mocked runner so tests can
// observe the inputs the spawner seam hands a child.
const codeSpawner: SubagentSpawner = {
  async spawn(opts) {
    const { spec, runtime } = opts;
    if (spec.type !== "agent" || spec.agent !== "code-agent")
      throw new Error("unexpected spawn type");
    const input = {
      ...(spec.input as object),
      objective: spec.task,
      projectThreatModel: runtime.projectThreatModel,
      attackSurfaceRegistry: runtime.attackSurfaceRegistry,
      backends: runtime.backends,
      subagentName: opts.subagentName,
    };
    const agent = createAgentFromConfig(codeAgentConfig, input, input as never);
    return (await agent.consume()) as never;
  },
  spawnMany: (items, worker) =>
    Promise.all(items.map((item, i) => worker(item, i))),
  start: () => Promise.reject(new Error("unexpected background spawn")),
  liveChildren: () => [],
} as SubagentSpawner;

import {
  runIncrementalWhiteboxAttackSurfaceWorkflow,
  runWhiteboxAttackSurfaceApp,
  runWhiteboxAttackSurfaceWorkflow,
  WhiteboxReconIncompleteError,
} from "./whiteboxAttackSurface";

let rootPath: string;
let session: SessionInfo;

beforeEach(() => {
  rootPath = mkdtempSync(join(tmpdir(), "whitebox-seams-"));
  session = {
    id: "ses_whitebox_seams",
    version: "test",
    targets: [],
    time: { created: 0, updated: 0 },
    rootPath,
    logsPath: join(rootPath, "logs"),
    findingsPath: join(rootPath, "findings"),
    scratchpadPath: join(rootPath, "scratchpad"),
    pocsPath: join(rootPath, "pocs"),
  } as SessionInfo;
});

afterEach(() => {
  mocks.codeAgentInputs.length = 0;
  mocks.consumeImpl = null;
  mocks.warnLog.mockClear();
  vi.restoreAllMocks();
  rmSync(rootPath, { recursive: true, force: true });
});

describe("runWhiteboxAttackSurfaceWorkflow — default seams are byte-identical", () => {
  it("bounds per-app work and batches each app’s discovery children", async () => {
    const spy = vi.spyOn(concurrencyModule, "runWithBoundedConcurrency");

    await runWhiteboxAttackSurfaceWorkflow({
      codebasePath: "/repo",
      model: {} as AIModel,
      session,
      surfaceIntegrationEnabled: false,
    });

    expect(spy).toHaveBeenCalledTimes(2);
    expect(spy.mock.calls[1][0]).toHaveLength(2);
    expect(spy.mock.calls[1][1]).toBe(2);
    const [items, concurrency] = spy.mock.calls[0];
    expect(items).toHaveLength(1);
    expect(concurrency).toBe(5);
  });

  it("mints one newSessionId() per child: umbrella + pages + apiEndpoints for one app", async () => {
    const spy = vi.spyOn(idModule, "newSessionId");

    await runWhiteboxAttackSurfaceWorkflow({
      codebasePath: "/repo",
      model: {} as AIModel,
      session,
      surfaceIntegrationEnabled: false,
    });

    expect(spy).toHaveBeenCalledTimes(3);
  });
});

describe("runWhiteboxAttackSurfaceWorkflow — custom seams", () => {
  it("mints every child id through the injected SessionIdFactory, umbrella first, then per-app tasks in dispatch order", async () => {
    const calls: Array<{ name: string; ordinal: number }> = [];
    const ids: SessionIdFactory = {
      newSessionId: (name, ordinal) => {
        calls.push({ name, ordinal });
        return `wb-${ordinal}`;
      },
    };

    await runWhiteboxAttackSurfaceWorkflow({
      codebasePath: "/repo",
      model: {} as AIModel,
      session,
      surfaceIntegrationEnabled: false,
      seams: inProcessSeams({ ids }),
    });

    expect(calls[0]).toEqual({ name: "whitebox-apps-discovery", ordinal: 0 });
    expect(calls.slice(1)).toEqual([
      { name: "Pages", ordinal: 1 },
      { name: "API Endpoints", ordinal: 2 },
    ]);
  });

  it("routes the per-app fan-out through a custom ConcurrencyRunner", async () => {
    const spawnMany = vi.fn(
      async (
        items: readonly unknown[],
        worker: (item: unknown, index: number) => Promise<unknown>,
      ) => Promise.all(items.map((item, index) => worker(item, index))),
    ) as unknown as ConcurrencyRunner["spawnMany"];

    await runWhiteboxAttackSurfaceWorkflow({
      codebasePath: "/repo",
      model: {} as AIModel,
      session,
      surfaceIntegrationEnabled: false,
      seams: inProcessSeams({ fanOut: { spawnMany } }),
    });

    expect(spawnMany).toHaveBeenCalledTimes(1);
  });

  it("rejects when the per-app fan-out would exceed maxDepth", async () => {
    await expect(
      runWhiteboxAttackSurfaceWorkflow({
        codebasePath: "/repo",
        model: {} as AIModel,
        session,
        surfaceIntegrationEnabled: false,
        seams: inProcessSeams({ limits: { maxDepth: 0 } as never }),
      }),
    ).rejects.toThrow(WorkflowLimitExceededError);
  });
});

describe("runWhiteboxAttackSurfaceWorkflow — AgentHooks", () => {
  it("inherits tool execution context in discovery child descriptors", async () => {
    const sharedContext: NonNullable<AgentHooks["toolExecutionContext"]> = {
      run: (_call, execute) => execute(),
    };
    const appContext: NonNullable<AgentHooks["toolExecutionContext"]> = {
      run: (_call, execute) => execute(),
    };
    const childContexts: AgentHooks["toolExecutionContext"][] = [];
    await runWhiteboxAttackSurfaceWorkflow({
      codebasePath: "/repo",
      model: "test-model",
      session,
      surfaceIntegrationEnabled: false,
      subagentSpawner: {
        ...codeSpawner,
        spawn: (request) => {
          childContexts.push(request.runtime.toolExecutionContext);
          return codeSpawner.spawn(request);
        },
      },
      hooks: { toolExecutionContext: sharedContext },
      seams: inProcessSeams({
        hooksForItem: () => ({ toolExecutionContext: appContext }),
      }),
    });
    expect(childContexts).toHaveLength(2);
    expect(mocks.codeAgentInputs[0]?.toolExecutionContext).toBe(sharedContext);
    expect(childContexts).toEqual([appContext, appContext]);
  });

  it("gives discovery children every inherited runtime field except the tool protocol", async () => {
    const hooks = Object.fromEntries(
      Object.keys(inheritRuntime({})).map((key) => [key, { sentinel: key }]),
    ) as AgentHooks;
    const runtimes: Record<string, unknown>[] = [];
    await runWhiteboxAttackSurfaceWorkflow({
      codebasePath: "/repo",
      model: "test-model",
      session,
      surfaceIntegrationEnabled: false,
      subagentSpawner: {
        ...codeSpawner,
        spawn: (request) => {
          runtimes.push(request.runtime as unknown as Record<string, unknown>);
          return codeSpawner.spawn(request);
        },
      },
      hooks,
    });
    expect(runtimes.length).toBeGreaterThan(0);
    for (const runtime of runtimes)
      for (const key of Object.keys(inheritRuntime({})) as Array<
        keyof AgentHooks
      >)
        expect(runtime[key], key).toBe(
          key === "toolProtocol" ? undefined : hooks[key],
        );
  });

  it("reaches the Phase 1 apps-discovery agent with the caller's own AgentHooks object", async () => {
    const backends = {
      __sentinel: "backends",
    } as unknown as AgentHooks["backends"];

    await runWhiteboxAttackSurfaceWorkflow({
      codebasePath: "/repo",
      model: {} as AIModel,
      session,
      surfaceIntegrationEnabled: false,
      hooks: { backends },
    });

    expect(mocks.codeAgentInputs[0]?.backends).toBe(backends);
  });

  it("reaches Phase 2 agents, with a per-app hooksForItem override applied by index", async () => {
    const sharedBackends = {
      __sentinel: "shared",
    } as unknown as AgentHooks["backends"];
    const overrideBackends = {
      __sentinel: "override-for-app-0",
    } as unknown as AgentHooks["backends"];

    await runWhiteboxAttackSurfaceWorkflow({
      codebasePath: "/repo",
      model: {} as AIModel,
      session,
      surfaceIntegrationEnabled: false,
      hooks: { backends: sharedBackends },
      subagentSpawner: codeSpawner,
      seams: inProcessSeams({
        hooksForItem: (_item, index) =>
          index === 0 ? { backends: overrideBackends } : {},
      }),
    });

    // [0] = Phase 1 apps-discovery agent — not part of the per-app fan-out,
    // so it keeps the shared hooks rather than the per-app override.
    expect(mocks.codeAgentInputs[0]?.backends).toBe(sharedBackends);
    // [1] = Pages, [2] = API Endpoints — both spawned for app index 0.
    expect(mocks.codeAgentInputs[1]?.backends).toBe(overrideBackends);
    expect(mocks.codeAgentInputs[2]?.backends).toBe(overrideBackends);
  });
});

describe("runWhiteboxAttackSurfaceApp — standalone, no runWhiteboxAttackSurfaceWorkflow involved", () => {
  const app: AppInfo = {
    name: "web",
    type: "web_application",
    framework: "next",
    description: "test app",
    location: ".",
  };

  it("constructs its discovery agents through the caller's own AgentHooks and reports success", async () => {
    const backends = {
      __sentinel: "standalone-backends",
    } as unknown as AgentHooks["backends"];
    const mintCalls: string[] = [];

    const failed = await runWhiteboxAttackSurfaceApp(app, 0, {
      codebasePath: "/repo",
      model: {} as AIModel,
      session,
      surfaceIntegrationEnabled: false,
      isSingleAppRepo: true,
      umbrellaId: "umbrella",
      mintChildId: (name) => {
        mintCalls.push(name);
        return `wb-${mintCalls.length}`;
      },
      agentLimiter: (fn) => fn(),
      hooks: { backends },
      subagentSpawner: codeSpawner,
      seams: inProcessSeams(),
    });

    expect(failed).toBe(false);
    expect(mintCalls).toEqual(["Pages", "API Endpoints"]);
    expect(mocks.codeAgentInputs).toHaveLength(2);
    expect(mocks.codeAgentInputs[0]?.backends).toBe(backends);
    expect(mocks.codeAgentInputs[1]?.backends).toBe(backends);
  });

  it("declares each discovery child's owned endpoint directory as plain data that survives a JSON spawn", async () => {
    const inputs: unknown[] = [];
    const failed = await runWhiteboxAttackSurfaceApp(app, 0, {
      codebasePath: rootPath,
      model: {} as AIModel,
      session,
      surfaceIntegrationEnabled: false,
      isSingleAppRepo: false,
      umbrellaId: "umbrella",
      mintChildId: (name) => name,
      agentLimiter: (fn) => fn(),
      hooks: {},
      subagentSpawner: {
        ...codeSpawner,
        spawn: (request) => {
          if (request.spec.type === "agent") inputs.push(request.spec.input);
          return codeSpawner.spawn(request);
        },
      },
      seams: inProcessSeams(),
    });

    expect(failed).toBe(false);
    expect(inputs).toHaveLength(2);
    for (const input of inputs) {
      expect(JSON.parse(JSON.stringify(input))).toMatchObject({
        endpointArtifactsApp: "web",
      });
      expect(input).not.toHaveProperty("validateResponse");
    }
  });

  it("logs the original batch admission error while preserving the failure result", async () => {
    const failure = new Error("batch admission failed");
    const failed = await runWhiteboxAttackSurfaceApp(app, 0, {
      codebasePath: "/repo",
      model: {} as AIModel,
      session,
      surfaceIntegrationEnabled: false,
      isSingleAppRepo: true,
      umbrellaId: "umbrella",
      mintChildId: (name) => name,
      hooks: {},
      subagentSpawner: {
        ...codeSpawner,
        spawnBatch: async () => {
          throw failure;
        },
      },
      seams: inProcessSeams(),
    });
    expect(failed).toBe(true);
    expect(mocks.errorLog).toHaveBeenCalledWith(
      'Phase 2: app "web" FAILED',
      failure,
      { error: String(failure), app: "web" },
    );
  });

  it("reports failure when a discovery agent throws, without throwing itself", async () => {
    mocks.consumeImpl = async (input) => {
      if (input.subagentName === "API Endpoints") {
        throw new Error("boom");
      }
      return { summary: "ok" };
    };

    const failed = await runWhiteboxAttackSurfaceApp(app, 0, {
      codebasePath: "/repo",
      model: {} as AIModel,
      session,
      surfaceIntegrationEnabled: false,
      isSingleAppRepo: true,
      umbrellaId: "umbrella",
      mintChildId: (name) => name,
      agentLimiter: (fn) => fn(),
      hooks: {},
      subagentSpawner: codeSpawner,
      seams: inProcessSeams(),
    });

    expect(failed).toBe(true);
  });
});

describe("opt-in incremental recon on the existing root", () => {
  it("roundtrips unchanged, modified, deleted and new assets through real backend tools without app fanout", async () => {
    const { LocalBackends } = await import("../tools/backends/local");
    const { documentEndpoint } = await import("../tools/documentEndpoint");
    const { documentApp } = await import("../tools/documentApp");
    const { readFileSync, existsSync } = await import("node:fs");
    const ownedRoot = join(rootPath, "owned-sandbox");
    const assetsPath = join(ownedRoot, "assets");
    const backends = LocalBackends({
      session,
      subagentSpawner: codeSpawner,
      agentCwd: ownedRoot,
      fileWorkspaceRoot: ownedRoot,
    });
    const riskScore = {
      score: 4,
      explanation: "retained",
      breakdown: {
        exposure: 1,
        dataSensitivity: 1,
        functionCriticality: 1,
        securityIndicators: 1,
      },
    };
    const endpoints = ["unchanged", "modified", "deleted"].map((name) => ({
      method: "GET",
      path: `/${name}`,
      file: `${name}.ts`,
      description: name,
      authRequired: true,
      pentestObjectives: ["preserve objective"],
      threatModel: "retained threat model",
      riskScore,
    }));
    const metadata = {
      name: "API",
      type: "api" as const,
      framework: "Express",
      description: "original app",
      location: "api",
    };
    const existing = {
      repoType: "monorepo",
      packageManager: "bun",
      apps: [{ ...metadata, pages: [], apiEndpoints: endpoints }],
      summary: {
        totalApps: 1,
        totalPages: 0,
        totalApiEndpoints: 3,
        totalPentestObjectives: 3,
      },
    };
    for (const [name, record] of [
      ["app", metadata],
      ...endpoints.map((ep) => [
        ep.path.slice(1),
        { ...ep, routePath: ep.path, appName: "API" },
      ]),
    ] as Array<[string, unknown]>) {
      const result = await backends.fs.write(
        join(assetsPath, "api", `${name}.json`),
        JSON.stringify(record),
        { mode: "overwrite" },
      );
      expect(result.success).toBe(true);
    }
    const unchanged = readFileSync(
      join(assetsPath, "api", "unchanged.json"),
      "utf8",
    );
    const ctx = {
      session,
      subagentSpawner: codeSpawner,
      agentCwd: ownedRoot,
      fileWorkspaceRoot: ownedRoot,
      backends,
      attackSurfaceArtifactsPath: assetsPath,
    };
    const fanOut = { spawnMany: vi.fn() };
    const ids = {
      newSessionId: vi.fn(
        (name: string, ordinal: number) => `${name}:${ordinal}`,
      ),
    };
    mocks.consumeImpl = async (input) => {
      expect(input.subagentId).toBe("whitebox-apps-discovery:0");
      expect(input.excludeTools).toEqual([]);
      expect(input.attackSurfaceArtifactsPath).toBe(assetsPath);
      expect(input.objective).toContain("shared libraries");
      expect(input.objective).not.toContain(
        "(e.g. utility functions, configs, tests) → skip",
      );
      expect(input.objective).toContain("deleted");
      const path = join(assetsPath, "api", "modified.json");
      const original = JSON.parse((await backends.fs.readRaw(path)).content);
      await backends.fs.write(
        path,
        JSON.stringify({
          ...original,
          description: "changed by shared auth dependency",
          riskScore: undefined,
        }),
        { mode: "overwrite" },
      );
      await backends.fs.delete(join(assetsPath, "api", "deleted.json"));
      const app = documentApp(ctx);
      if (!app.execute) throw new Error("Missing document_app executor");
      await app.execute(
        {
          appName: "New app",
          appType: "api",
          framework: "Express",
          description: "new app",
          location: "new-app",
          toolCallDescription: "new app",
        } as never,
        {} as never,
      );
      const endpoint = documentEndpoint(ctx);
      if (!endpoint.execute)
        throw new Error("Missing document_endpoint executor");
      const output = await endpoint.execute(
        {
          appName: "New app",
          routePath: "/new",
          method: "GET",
          file: "new-app/route.ts",
          description: "new endpoint",
          riskLevel: "LOW",
          toolCallDescription: "new endpoint",
        } as never,
        {} as never,
      );
      expect(output).toMatchObject({ success: true });
      const withoutMethod = await endpoint.execute(
        {
          appName: "New app",
          routePath: "/no-method",
          file: "new-app/no-method.ts",
          description: "endpoint documented without a method",
          riskLevel: "LOW",
          toolCallDescription: "endpoint without method",
        } as never,
        {} as never,
      );
      expect(withoutMethod).toMatchObject({ success: true });
      return {
        repoType: "monorepo",
        packageManager: "bun",
        changedApps: ["API", "New app"],
        addedEndpoints: 1,
        modifiedEndpoints: 1,
        removedEndpoints: 1,
        summary: "incremental",
      };
    };
    const result = await runWhiteboxAttackSurfaceWorkflow({
      codebasePath: ownedRoot,
      model: {} as AIModel,
      session,
      hooks: { backends },
      seams: inProcessSeams({ fanOut, ids }),
      incremental: {
        assetsPath,
        diffPath: join(ownedRoot, "diff.txt"),
        existingResult: existing,
      },
    });
    expect(fanOut.spawnMany).not.toHaveBeenCalled();
    expect(ids.newSessionId.mock.calls).toEqual([
      ["whitebox-apps-discovery", 0],
    ]);
    expect(mocks.codeAgentInputs).toHaveLength(1);
    const api = result.apps.find((app) => app.name === "API");
    if (!api) throw new Error("Missing retained API");
    expect(api.apiEndpoints.find((ep) => ep.path === "/unchanged")).toEqual(
      endpoints[0],
    );
    expect(
      readFileSync(join(assetsPath, "api", "unchanged.json"), "utf8"),
    ).toBe(unchanged);
    expect(api.apiEndpoints.find((ep) => ep.path === "/modified")).toEqual({
      ...endpoints[1],
      description: "changed by shared auth dependency",
    });
    expect(api.apiEndpoints.some((ep) => ep.path === "/deleted")).toBe(false);
    expect(
      result.apps.find((app) => app.name === "New app")?.apiEndpoints[0],
    ).toMatchObject({ path: "/new", file: "new-app/route.ts" });
    expect(
      result.apps
        .find((app) => app.name === "New app")
        ?.apiEndpoints.find((ep) => ep.path === "/no-method"),
    ).toMatchObject({ method: "UNKNOWN", file: "new-app/no-method.ts" });
    expect(existsSync(join(session.rootPath, "assets"))).toBe(false);
    expect(existsSync(join(session.rootPath, "apps"))).toBe(false);
  });

  it("leaves the unmarked schema, objective, tools and identity unchanged", async () => {
    const { AppsDiscoveryResultSchema } = await import(
      "../agents/whitebox-attack-surface/types"
    );
    const { WHITEBOX_APPS_DISCOVERY_SYSTEM_PROMPT } = await import(
      "../agents/whitebox-attack-surface/prompts"
    );
    const ids = {
      newSessionId: vi.fn(
        (name: string, ordinal: number) => `${name}:${ordinal}`,
      ),
    };
    mocks.consumeImpl = async () => ({
      repoType: "single-app",
      packageManager: "bun",
      apps: [],
    });
    await runWhiteboxAttackSurfaceWorkflow({
      codebasePath: "/repo",
      model: {} as AIModel,
      session,
      seams: inProcessSeams({ ids }),
    });
    const input = mocks.codeAgentInputs[0];
    expect(input.responseSchema).toBe(AppsDiscoveryResultSchema);
    expect(input.system).toBe(WHITEBOX_APPS_DISCOVERY_SYSTEM_PROMPT);
    expect(
      createHash("sha256").update(String(input.objective)).digest("hex"),
    ).toBe("3c3e60247a41caec90ecf55afb4a0c2b619175e2831d655d0e8a6929635fbc2e");
    expect(input.objective).toMatch(
      /^# Identify All Applications in the Repository/,
    );
    expect(input.objective).not.toContain("Incremental Attack Surface");
    expect(input.excludeTools).toEqual(["document_endpoint"]);
    expect(input).not.toHaveProperty("attackSurfaceArtifactsPath");
    expect(ids.newSessionId.mock.calls).toEqual([
      ["whitebox-apps-discovery", 0],
    ]);
  });
});

it("reads more than 500 endpoint artifacts through bounded owned-backend pages", async () => {
  const { LocalBackends } = await import("../tools/backends/local");
  const { mkdirSync, writeFileSync } = await import("node:fs");
  const ownedRoot = join(rootPath, "sandbox");
  const assetsPath = join(ownedRoot, "assets");
  mkdirSync(join(assetsPath, "api"), { recursive: true });
  writeFileSync(
    join(assetsPath, "api", "app.json"),
    JSON.stringify({
      name: "API",
      type: "api",
      framework: "Express",
      description: "large app",
      location: "api",
    }),
  );
  for (let index = 0; index < 513; index++)
    writeFileSync(
      join(assetsPath, "api", `asset_${index}.json`),
      JSON.stringify({
        method: "GET",
        routePath: `/route-${index}`,
        file: `route-${index}.ts`,
        pentestObjectives: [],
      }),
    );
  const backends = LocalBackends({
    session,
    agentCwd: ownedRoot,
    fileWorkspaceRoot: ownedRoot,
    subagentSpawner: codeSpawner,
  });
  const run = vi.spyOn(backends.command, "run");
  mocks.consumeImpl = async () => ({ changedApps: [] });
  const result = await runWhiteboxAttackSurfaceWorkflow({
    codebasePath: ownedRoot,
    model: {} as AIModel,
    session,
    hooks: { backends },
    incremental: {
      assetsPath,
      diffPath: join(ownedRoot, "diff"),
      existingResult: {
        repoType: "single-app",
        packageManager: "bun",
        apps: [],
        summary: {
          totalApps: 0,
          totalPages: 0,
          totalApiEndpoints: 0,
          totalPentestObjectives: 0,
        },
      },
    },
  });
  expect(result.apps[0].apiEndpoints).toHaveLength(513);
  expect(
    new Set(result.apps[0].apiEndpoints.map((endpoint) => endpoint.path)).size,
  ).toBe(513);
  expect(run).toHaveBeenCalledTimes(9);
});

it.each([
  "command-failure",
  "non-advancing",
  "short-final-page",
])("rejects incomplete artifact pagination: %s", async (failure) => {
  const { LocalBackends } = await import("../tools/backends/local");
  const backends = LocalBackends({
    session,
    agentCwd: rootPath,
    subagentSpawner: codeSpawner,
  });
  vi.spyOn(backends.fs, "list").mockResolvedValue({
    success: true,
    error: "",
    files: [],
    truncated: true,
    directory: rootPath,
    count: 500,
  });
  vi.spyOn(backends.command, "run").mockImplementation(async function* () {
    yield {
      type: "stdout",
      seq: 0,
      bytes: JSON.stringify({
        files: [],
        total: 501,
        next: failure === "short-final-page" ? null : 64,
      }),
    };
    yield {
      type: "end",
      exitCode: failure === "command-failure" ? 1 : 0,
      timedOut: false,
    };
  });
  mocks.consumeImpl = async () => ({ changedApps: [] });
  await expect(
    runWhiteboxAttackSurfaceWorkflow({
      codebasePath: rootPath,
      model: {} as AIModel,
      session,
      hooks: { backends },
      incremental: {
        assetsPath: rootPath,
        diffPath: join(rootPath, "diff"),
        existingResult: {
          repoType: "single-app",
          packageManager: "bun",
          apps: [],
          summary: {
            totalApps: 0,
            totalPages: 0,
            totalApiEndpoints: 0,
            totalPentestObjectives: 0,
          },
        },
      },
    }),
  ).rejects.toThrow(/enumeration|pagination/);
});

const incrementalApp = {
  name: "API",
  type: "api" as const,
  framework: "Express",
  description: "app",
  location: "api",
};

const previousEndpoint = {
  method: "GET",
  path: "/previous",
  file: "api.ts",
  pentestObjectives: [],
};

const existingResult = {
  repoType: "single-app",
  packageManager: "bun",
  apps: [{ ...incrementalApp, pages: [], apiEndpoints: [previousEndpoint] }],
  summary: {
    totalApps: 1,
    totalPages: 0,
    totalApiEndpoints: 1,
    totalPentestObjectives: 0,
  },
};

function workflowCompletions() {
  const eventBus = new AgentEventBus();
  const statuses: string[] = [];
  eventBus.on("subagent-spawn", ({ subagentId, name }) => {
    if (name !== "Whitebox Apps Discovery" && name !== "Incremental Recon")
      return;
    eventBus.on("subagent-complete", (event) => {
      if (event.subagentId === subagentId) statuses.push(event.status);
    });
  });
  return { eventBus, statuses };
}

async function incrementalArtifactFixture(
  file: string,
  record: unknown,
  consume: (input: Record<string, unknown>) => Promise<unknown> = async () => ({
    changedApps: [],
  }),
) {
  const { LocalBackends } = await import("../tools/backends/local");
  const { mkdirSync, writeFileSync } = await import("node:fs");
  const assetsPath = join(rootPath, "assets");
  const appPath = join(assetsPath, "api");
  mkdirSync(appPath, { recursive: true });
  writeFileSync(join(appPath, "app.json"), JSON.stringify(incrementalApp));
  for (const [name, asset] of Object.entries({
    [endpointAssetFileName(incrementalApp.name, previousEndpoint.path)]: {
      ...previousEndpoint,
      routePath: previousEndpoint.path,
    },
    [file]: record,
  })) {
    writeFileSync(join(appPath, name), JSON.stringify(asset));
  }
  const backends = LocalBackends({
    session,
    agentCwd: rootPath,
    fileWorkspaceRoot: rootPath,
    subagentSpawner: codeSpawner,
  });
  mocks.consumeImpl = consume;
  const { eventBus, statuses } = workflowCompletions();
  return {
    artifactPath: join(appPath, file),
    statuses,
    result: runWhiteboxAttackSurfaceWorkflow({
      codebasePath: rootPath,
      model: {} as AIModel,
      session,
      eventBus,
      hooks: { backends },
      incremental: {
        assetsPath,
        diffPath: join(rootPath, "diff"),
        existingResult,
      },
    }),
  };
}

it.each([
  {
    label: "existing endpoint edit",
    file: endpointAssetFileName(incrementalApp.name, previousEndpoint.path),
    record: {
      routePath: previousEndpoint.path,
      method: "GET",
      authRequired: "yes",
    },
    field: "authRequired",
  },
  {
    label: "new endpoint",
    file: "asset_new_invalid.json",
    record: { routePath: "/new-invalid", method: "GET", line: "12" },
    field: "line",
  },
  {
    label: "app metadata",
    file: "app.json",
    record: { ...incrementalApp, framework: 123 },
    field: "framework",
  },
])("rejects incremental recon with an invalid $label without reporting completion", async ({
  file,
  record,
  field,
}) => {
  const { artifactPath, statuses, result } = await incrementalArtifactFixture(
    file,
    record,
  );
  await expect(result).rejects.toBeInstanceOf(WhiteboxReconIncompleteError);
  await expect(result).rejects.toMatchObject({
    artifacts: [
      { path: artifactPath, issues: [{ path: [field], code: "invalid_type" }] },
    ],
  });
  expect(statuses).toEqual(["failed"]);
});

type ResponseValidatorInput = (answer: unknown) => Promise<string | undefined>;

const invalidNewEndpoint = {
  routePath: "/new-endpoint",
  method: "GET",
  file: "api.ts",
  line: "12",
};

it("refuses an invalid incremental artifact with its path, field and expected format until the agent replaces it in place", async () => {
  const { readFileSync, renameSync, writeFileSync } = await import("node:fs");
  const appPath = join(rootPath, "assets", "api");
  const validPath = join(
    appPath,
    endpointAssetFileName(incrementalApp.name, previousEndpoint.path),
  );
  const feedback: Array<string | undefined> = [];
  let validBefore = "";
  const { artifactPath, statuses, result } = await incrementalArtifactFixture(
    "asset_new.json",
    invalidNewEndpoint,
    async (input) => {
      const validate = input.validateResponse as ResponseValidatorInput;
      const answer = { changedApps: ["API"] };
      validBefore = readFileSync(validPath, "utf-8");
      feedback.push(await validate(answer));
      const copy = join(appPath, "asset_new_corrected.json");
      writeFileSync(copy, JSON.stringify({ ...invalidNewEndpoint, line: 12 }));
      feedback.push(await validate(answer));
      renameSync(copy, artifactPath);
      feedback.push(await validate(answer));
      return answer;
    },
  );
  const recon = await result;
  const [first, stale, accepted] = feedback;
  for (const refusal of [first, stale]) {
    expect(refusal).toContain(artifactPath);
    expect(refusal).toContain("`line`");
    expect(refusal).toContain("expected number");
    expect(refusal).not.toContain('"12"');
    expect(refusal).not.toContain(validPath);
    expect(refusal).toContain("Rewrite each file above in place");
    expect(refusal).not.toContain("`document_endpoint` again");
  }
  expect(accepted).toBeUndefined();
  expect(readFileSync(validPath, "utf-8")).toBe(validBefore);
  expect(recon.apps[0]?.apiEndpoints).toEqual(
    expect.arrayContaining([
      expect.objectContaining(previousEndpoint),
      expect.objectContaining({ path: "/new-endpoint", line: 12 }),
    ]),
  );
  expect(recon.apps[0]?.apiEndpoints).toHaveLength(2);
  expect(statuses).toEqual(["completed"]);
});

it("fails without completing and leaves the previous baseline intact when the agent exhausts its budget with invalid artifacts", async () => {
  const baseline = structuredClone(existingResult);
  const refusals: Array<string | undefined> = [];
  const budgetExhausted = new Error(
    "Structured agent ended without a validated response",
  );
  const { artifactPath, statuses, result } = await incrementalArtifactFixture(
    "asset_new.json",
    invalidNewEndpoint,
    async (input) => {
      const validate = input.validateResponse as ResponseValidatorInput;
      refusals.push(await validate({ changedApps: [] }));
      refusals.push(await validate({ changedApps: [] }));
      throw budgetExhausted;
    },
  );
  const failure = await result.catch((error: unknown) => error);
  expect(failure).toBeInstanceOf(WhiteboxReconIncompleteError);
  expect(failure).toMatchObject({
    cause: budgetExhausted,
    artifacts: [
      {
        path: artifactPath,
        issues: [{ path: ["line"], code: "invalid_type" }],
      },
    ],
  });
  expect(refusals).toHaveLength(2);
  for (const refusal of refusals) expect(refusal).toContain(artifactPath);
  expect(statuses).toEqual(["failed"]);
  expect(existingResult).toEqual(baseline);
});

it("refuses a classic incremental response with a non-JSON artifact and accepts the in-place correction", async () => {
  const { writeFileSync } = await import("node:fs");
  const git = (...args: string[]) =>
    execFileSync("git", args, { cwd: rootPath });
  git("init", "--quiet");
  git(
    "-c",
    "user.name=Test",
    "-c",
    "user.email=test@example.com",
    "-c",
    "commit.gpgsign=false",
    "commit",
    "--allow-empty",
    "--quiet",
    "-m",
    "initial",
  );
  const sha = git("rev-parse", "HEAD").toString().trim();
  const path = join(rootPath, "assets", "api", "asset_new.json");
  const feedback: Array<string | undefined> = [];
  mocks.consumeImpl = async (input) => {
    const validate = input.validateResponse as ResponseValidatorInput;
    writeFileSync(path, "{");
    feedback.push(await validate({ summary: "ok" }));
    writeFileSync(path, JSON.stringify({ ...invalidNewEndpoint, line: 12 }));
    feedback.push(await validate({ summary: "ok" }));
    return { summary: "ok" };
  };
  const { eventBus, statuses } = workflowCompletions();
  const recon = await runIncrementalWhiteboxAttackSurfaceWorkflow({
    codebasePath: rootPath,
    currentCommitSha: sha,
    previousCommitSha: sha,
    existingResult,
    model: {} as AIModel,
    session,
    eventBus,
  });
  expect(feedback[0]).toContain(path);
  expect(feedback[0]).toContain("not valid JSON");
  expect(feedback[1]).toBeUndefined();
  expect(recon.apps[0]?.apiEndpoints).toHaveLength(2);
  expect(statuses).toEqual(["completed"]);
});

it("normalizes nullable fields in an incremental edit and reports completion", async () => {
  const { statuses, result } = await incrementalArtifactFixture(
    endpointAssetFileName(incrementalApp.name, previousEndpoint.path),
    {
      routePath: previousEndpoint.path,
      file: previousEndpoint.file,
      method: null,
      handler: null,
      line: null,
      authRequired: null,
      description: null,
      pentestObjectives: null,
      riskScore: null,
      threatModel: null,
      transport: null,
      grpc: null,
    },
  );
  expect((await result).apps[0]?.apiEndpoints).toEqual([
    { ...previousEndpoint, method: "UNKNOWN" },
  ]);
  expect(statuses).toEqual(["completed"]);
  expect(mocks.warnLog).not.toHaveBeenCalled();
});

it("rejects full recon when endpoint validation would skip an artifact", async () => {
  const { mkdirSync, writeFileSync } = await import("node:fs");
  const folder = join(rootPath, "assets", "web");
  mkdirSync(folder, { recursive: true });
  const path = join(folder, "asset_bad.json");
  writeFileSync(
    path,
    JSON.stringify({ routePath: "/bad", authRequired: "yes" }),
  );
  const { eventBus, statuses } = workflowCompletions();
  await expect(
    runWhiteboxAttackSurfaceWorkflow({
      codebasePath: rootPath,
      model: {} as AIModel,
      session,
      eventBus,
      surfaceIntegrationEnabled: false,
    }),
  ).rejects.toMatchObject({
    name: "WhiteboxReconIncompleteError",
    artifacts: [
      { path, issues: [{ path: ["authRequired"], code: "invalid_type" }] },
    ],
  });
  expect(statuses).toEqual(["failed"]);
});

it.each([
  false,
  true,
])("validates classic incremental artifacts after seeding (invalid edit: %s)", async (invalid) => {
  const { writeFileSync } = await import("node:fs");
  const git = (...args: string[]) =>
    execFileSync("git", args, { cwd: rootPath });
  git("init", "--quiet");
  git(
    "-c",
    "user.name=Test",
    "-c",
    "user.email=test@example.com",
    "-c",
    "commit.gpgsign=false",
    "commit",
    "--allow-empty",
    "--quiet",
    "-m",
    "initial",
  );
  const sha = git("rev-parse", "HEAD").toString().trim();
  const path = join(
    rootPath,
    "assets",
    "api",
    endpointAssetFileName(incrementalApp.name, previousEndpoint.path),
  );
  mocks.consumeImpl = async () => {
    if (invalid)
      writeFileSync(
        path,
        JSON.stringify({
          routePath: previousEndpoint.path,
          authRequired: "yes",
        }),
      );
    return { summary: "ok" };
  };
  const { eventBus, statuses } = workflowCompletions();
  const result = runIncrementalWhiteboxAttackSurfaceWorkflow({
    codebasePath: rootPath,
    currentCommitSha: sha,
    previousCommitSha: sha,
    existingResult,
    model: {} as AIModel,
    session,
    eventBus,
  });
  if (invalid) {
    await expect(result).rejects.toBeInstanceOf(WhiteboxReconIncompleteError);
    await expect(result).rejects.toMatchObject({
      artifacts: [
        { path, issues: [{ path: ["authRequired"], code: "invalid_type" }] },
      ],
    });
    expect(statuses).toEqual(["failed"]);
  } else {
    expect((await result).apps[0]?.apiEndpoints[0]).toMatchObject(
      previousEndpoint,
    );
    expect(statuses).toEqual(["completed"]);
  }
});

it.each([
  ["unreadable", undefined, "Recon artifact read failed"],
  [
    "invalid",
    JSON.stringify({ routePath: 1 }),
    "Recon artifact failed validation",
  ],
  ["non-JSON", "{", "Recon artifact is not valid JSON"],
  [
    "invalid app metadata",
    "{}",
    "Recon artifact failed validation",
    "app.json",
  ],
])("reports a %s incremental asset with a static message and the path as a property", async (_name, content, message, file = "asset_0.json") => {
  const { LocalBackends } = await import("../tools/backends/local");
  const { mkdirSync, writeFileSync } = await import("node:fs");
  const ownedRoot = join(rootPath, "owned-sandbox-bad-asset");
  const assetsPath = join(ownedRoot, "assets");
  mkdirSync(join(assetsPath, "api"), { recursive: true });
  writeFileSync(
    join(assetsPath, "api", "app.json"),
    JSON.stringify({
      name: "API",
      type: "api",
      framework: "Express",
      description: "app",
      location: "api",
    }),
  );
  const assetPath = join(assetsPath, "api", file);
  const backends = LocalBackends({
    session,
    agentCwd: ownedRoot,
    fileWorkspaceRoot: ownedRoot,
    subagentSpawner: codeSpawner,
  });
  if (content === undefined) {
    const readRaw = backends.fs.readRaw.bind(backends.fs);
    vi.spyOn(backends.fs, "readRaw").mockImplementation(async (path) =>
      path.endsWith("asset_0.json")
        ? ({ success: false, error: "denied", content: "" } as never)
        : readRaw(path),
    );
  }
  writeFileSync(assetPath, content ?? "{}");
  mocks.consumeImpl = async () => ({ changedApps: [] });
  const error = await runWhiteboxAttackSurfaceWorkflow({
    codebasePath: ownedRoot,
    model: {} as AIModel,
    session,
    hooks: { backends },
    incremental: {
      assetsPath,
      diffPath: join(ownedRoot, "diff"),
      existingResult: {
        repoType: "single-app",
        packageManager: "bun",
        apps: [],
        summary: {
          totalApps: 0,
          totalPages: 0,
          totalApiEndpoints: 0,
          totalPentestObjectives: 0,
        },
      },
    },
  }).catch((e: unknown) => e as Error & { path?: string });
  expect(error).toBeInstanceOf(Error);
  expect((error as Error).message).toBe(message);
  expect((error as Error & { path?: string }).path).toBe(assetPath);
});

it("uses the injected ID factory for surface endpoint children in dispatch order", async () => {
  vi.spyOn(surfaceModule, "mapAppWithSurface").mockReturnValue({
    mode: "surface",
    frameworks: ["express"],
    endpoints: ["/first", "/second"].map((path) => ({
      method: ["GET"],
      kind: "api",
      path,
      handler: "handler",
      file: "routes.ts",
      line: 1,
      framework: "express",
      auth: [],
      internal: false,
    })),
  });
  const ids = {
    newSessionId: vi.fn(
      (name: string, ordinal: number) => `${name}:${ordinal}`,
    ),
  };
  const spawner = { ...codeSpawner };
  const spawn = vi.spyOn(spawner, "spawn");
  const randomId = vi.spyOn(idModule, "newSessionId");

  await runWhiteboxAttackSurfaceWorkflow({
    codebasePath: "/repo",
    model: {} as AIModel,
    session,
    seams: inProcessSeams({ ids }),
    subagentSpawner: spawner,
  });

  expect(ids.newSessionId.mock.calls).toEqual([
    ["whitebox-apps-discovery", 0],
    ["web: GET /first", 1],
    ["web: GET /second", 2],
  ]);
  expect(spawn.mock.calls.map(([opts]) => opts.subagentId)).toEqual([
    "web: GET /first:1",
    "web: GET /second:2",
  ]);
  for (const [{ spec }] of spawn.mock.calls) {
    const durable = JSON.parse(JSON.stringify(spec));
    expect(durable.input).toMatchObject({ endpointArtifactsApp: "web" });
    expect(
      codeAgentConfig.hooks?.validatesResponse?.(durable.input, {} as never),
    ).toBe(true);
  }
  expect(randomId).not.toHaveBeenCalled();
});

it("refuses a full-recon surface endpoint child over its invalid file through its JSON-serialized input, and keeps the in-place correction", async () => {
  const { writeFileSync } = await import("node:fs");
  vi.spyOn(surfaceModule, "mapAppWithSurface").mockReturnValue({
    mode: "surface",
    frameworks: ["express"],
    endpoints: [
      {
        method: ["GET"],
        kind: "api",
        path: "/first",
        handler: "handler",
        file: "routes.ts",
        line: 1,
        framework: "express",
        auth: [],
        internal: false,
      },
    ],
  });
  const feedback: Array<string | undefined> = [];
  let artifact = "";
  mocks.consumeImpl = async (input) => {
    if (String(input.objective).startsWith("# Identify All Applications"))
      return {
        repoType: "single-app",
        packageManager: "bun",
        apps: [
          {
            name: "web",
            type: "web_application",
            framework: "next",
            description: "test app",
            location: ".",
          },
        ],
      };
    const durable = JSON.parse(JSON.stringify(input));
    artifact = `${durable.endpointArtifactsApp}/${endpointAssetFileName("web", "/first")}`;
    const artifactPath = join(rootPath, "assets", artifact);
    const endpoint = {
      routePath: "/first",
      method: "GET",
      file: "routes.ts",
    };
    const run = {
      toolCalls: () => [
        {
          toolCallId: "call_1",
          toolName: "document_endpoint",
          success: true,
          artifact,
        },
      ],
      session,
    } as never;
    const answer = { endpointsDocumented: 1, summary: "ok" };
    writeFileSync(artifactPath, JSON.stringify({ ...endpoint, line: "1" }));
    feedback.push(
      await codeAgentConfig.hooks?.validateResponse?.(durable, answer, run),
    );
    writeFileSync(artifactPath, JSON.stringify({ ...endpoint, line: 1 }));
    feedback.push(
      await codeAgentConfig.hooks?.validateResponse?.(durable, answer, run),
    );
    return answer;
  };

  const result = await runWhiteboxAttackSurfaceWorkflow({
    codebasePath: "/repo",
    model: {} as AIModel,
    session,
    subagentSpawner: codeSpawner,
  });

  const [refusal, accepted] = feedback;
  expect(refusal).toContain(artifact);
  expect(refusal).not.toContain(rootPath);
  expect(refusal).toContain("`line`");
  expect(refusal).toContain("expected number");
  expect(accepted).toBeUndefined();
  expect(result.apps[0]?.apiEndpoints).toEqual([
    expect.objectContaining({ path: "/first", line: 1 }),
  ]);
});

describe("whitebox discovery umbrella lifecycle", () => {
  it("completes the umbrella once when Phase 2 fan-out rejects and preserves the cause", async () => {
    const failure = new Error("All whitebox recon app children failed");
    const eventBus = new AgentEventBus();
    const completions: { subagentId: string; status: string }[] = [];
    const errors: unknown[] = [];
    eventBus.on("error", ({ error }) => {
      errors.push(error);
    });
    eventBus.on("subagent-complete", (event) => {
      completions.push(event);
    });
    await expect(
      runWhiteboxAttackSurfaceWorkflow({
        codebasePath: "/repo",
        model: {} as AIModel,
        session,
        eventBus,
        surfaceIntegrationEnabled: false,
        seams: inProcessSeams({
          ids: { newSessionId: () => "ses_discovery_umbrella" },
          fanOut: {
            spawnMany: async () => {
              eventBus.emit("error", {
                error: failure,
                subagentId: "ses_pages_child",
              });
              throw failure;
            },
          },
        }),
      }),
    ).rejects.toBe(failure);
    expect(completions).toEqual([
      { subagentId: "ses_discovery_umbrella", status: "failed" },
    ]);
    expect(errors).toEqual([failure]);
  });
  it("completes the umbrella once when Phase 2 is cancelled without replacing the abort reason", async () => {
    const controller = new AbortController();
    const failure = new DOMException("cancelled", "AbortError");
    const eventBus = new AgentEventBus();
    const completions: { subagentId: string; status: string }[] = [];
    eventBus.on("subagent-complete", (event) => {
      completions.push(event);
    });
    let cancel!: (reason: unknown) => void;
    let started!: () => void;
    const entered = new Promise<void>((resolve) => {
      started = resolve;
    });
    const pending = runWhiteboxAttackSurfaceWorkflow({
      codebasePath: "/repo",
      model: {} as AIModel,
      session,
      eventBus,
      abortSignal: controller.signal,
      surfaceIntegrationEnabled: false,
      seams: inProcessSeams({
        ids: { newSessionId: () => "ses_cancelled_umbrella" },
        fanOut: {
          spawnMany: () =>
            new Promise<never>((_resolve, reject) => {
              cancel = reject;
              started();
            }),
        },
      }),
    });
    await entered;
    const rejected = expect(pending).rejects.toBe(failure);
    controller.abort(failure);
    cancel(controller.signal.reason);
    await rejected;
    expect(completions).toEqual([
      { subagentId: "ses_cancelled_umbrella", status: "failed" },
    ]);
  });

  it("keeps exactly one successful umbrella completion on the existing success path", async () => {
    const eventBus = new AgentEventBus();
    const completions: { subagentId: string; status: string }[] = [];
    eventBus.on("subagent-complete", (event) => {
      completions.push(event);
    });
    await runWhiteboxAttackSurfaceWorkflow({
      codebasePath: "/repo",
      model: {} as AIModel,
      session,
      eventBus,
      surfaceIntegrationEnabled: false,
      seams: inProcessSeams({
        ids: { newSessionId: (_name, ordinal) => `ses_success_${ordinal}` },
      }),
    });
    expect(
      completions.filter((event) => event.subagentId === "ses_success_0"),
    ).toEqual([{ subagentId: "ses_success_0", status: "completed" }]);
  });
});
