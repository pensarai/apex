import { describe, expect, it, vi } from "vitest";
import { reconWorkerConfig } from "../agents/recon-worker/config";
import { nativeAgentDefinition } from "../harness/agentSpawn";
import type { SpawnOptions } from "../harness/subagentSpawner";
import { StoppedByParentError } from "../harness/subagentSpawner";
import type { SpecializedAgentInput } from "../harness/types";
import { spawnReconAgent } from "./spawnReconAgent";
import type { ToolContext } from "./types";

function fixture(
  activeToolNames?: string[],
  response = "Inspected the OAuth callback.",
) {
  const spawnBatch = vi.fn(async () => [
    { status: "fulfilled", value: response },
  ]);
  const tool = spawnReconAgent({
    model: "test-model",
    activeToolNames,
    toolProtocol: "direct",
    session: {
      id: "parent",
      rootPath: "/unused",
      targets: ["https://console.example.test"],
    },
    subagentSpawner: { spawnBatch },
  } as unknown as ToolContext);
  const execute = tool.execute;
  if (!execute) throw new Error("spawn_recon_agent must have an executor");
  const run = (target?: string) =>
    execute(
      {
        tasks: [{ name: "review", goal: "Review auth controls", target }],
        toolCallDescription: "Review auth controls",
      },
      { toolCallId: "call", messages: [] },
    );
  return { run, spawnBatch };
}

describe("recon worker targets", () => {
  it.each([
    ["console.example.test", "https://console.example.test"],
    [
      "console.example.test:8443/path",
      "https://console.example.test:8443/path",
    ],
    ["http://console.example.test/path", "http://console.example.test/path"],
    [undefined, undefined],
  ])("passes a browser-ready authorized target for %s", async (input, target) => {
    const { run, spawnBatch } = fixture();
    await run(input);
    expect(spawnBatch).toHaveBeenCalledWith(
      [
        expect.objectContaining({
          spec: expect.objectContaining({
            agent: "recon-worker",
            input: expect.objectContaining({ target }),
          }),
        }),
      ],
      expect.anything(),
    );
  });
  it("passes the parent's tool restrictions and protocol to the worker", async () => {
    const { run, spawnBatch } = fixture(["http_request", "spawn_recon_agent"]);
    await run();
    expect(spawnBatch).toHaveBeenCalledWith(
      [
        expect.objectContaining({
          spec: expect.objectContaining({
            input: expect.objectContaining({
              excludeTools: expect.arrayContaining([
                "clone_repository",
                "execute_command",
              ]),
            }),
          }),
          runtime: expect.objectContaining({ toolProtocol: "direct" }),
        }),
      ],
      expect.anything(),
    );
  });
  it("returns the final worker summary across a workflow boundary without a shared bus", async () => {
    const { run } = fixture();
    expect(await run()).toMatchObject({
      success: true,
      results: [{ output: "Inspected the OAuth callback." }],
    });
  });
  it("reports workers that finish without a summary", async () => {
    const { run } = fixture(undefined, "");
    expect(await run()).toMatchObject({
      success: false,
      failedTasks: 1,
      results: [{ error: "Worker returned no final summary." }],
    });
  });
  it("rejects out-of-scope hosts before starting any workers", async () => {
    const { run, spawnBatch } = fixture();
    expect(await run("outside.example.test")).toMatchObject({ success: false });
    expect(spawnBatch).not.toHaveBeenCalled();
  });
});

describe("recon workers in the background", () => {
  function background(live = 0) {
    const results: Array<{
      resolve: (value: unknown) => void;
      reject: (error: Error) => void;
    }> = [];
    const start = vi.fn(async (opts: SpawnOptions<unknown>) => {
      const childId = `ses_${opts.subagentName}`;
      const result = new Promise((resolve, reject) =>
        results.push({ resolve, reject }),
      );
      return { childId, result };
    });
    const spawnBatch = vi.fn();
    const push = vi.fn();
    const tool = spawnReconAgent({
      model: "test-model",
      session: {
        id: "parent",
        rootPath: "/unused",
        targets: ["https://console.example.test"],
      },
      subagentSpawner: {
        spawnBatch,
        start,
        liveChildren: () =>
          Array.from({ length: live }, (_, i) => ({ childId: `c${i}` })),
      },
      inbox: { push },
    } as unknown as ToolContext);
    const execute = tool.execute;
    if (!execute) throw new Error("spawn_recon_agent must have an executor");
    const run = (names: string[]) =>
      execute(
        {
          tasks: names.map((name) => ({ name, goal: `Map ${name}` })),
          wait: false,
          toolCallDescription: "Fan out",
        },
        { toolCallId: "call", messages: [] },
      );
    return { run, start, spawnBatch, push, results };
  }

  it("starts each worker at once and delivers each completion to the inbox", async () => {
    const { run, start, spawnBatch, push, results } = background();
    expect(await run(["admin", "api"])).toMatchObject({
      success: true,
      status: "running",
      results: [
        { name: "admin", subagentId: "ses_admin" },
        { name: "api", subagentId: "ses_api" },
      ],
    });
    expect(start).toHaveBeenCalledTimes(2);
    expect(start.mock.calls[0]?.[0]).toMatchObject({
      spec: { agent: "recon-worker" },
      parentSessionId: "parent",
    });
    expect(spawnBatch).not.toHaveBeenCalled();
    expect(push).not.toHaveBeenCalled();

    results[0]?.resolve("Mapped the admin service.");
    results[1]?.resolve("");
    await vi.waitFor(() => expect(push).toHaveBeenCalledTimes(2));
    const [admin, api] = push.mock.calls.map(([message]) => message);
    expect(admin).toMatchObject({
      origin: "subagent-completed",
      outcome: "completed",
      from: { sessionId: "ses_admin", name: "admin" },
    });
    expect(JSON.parse(admin.text)).toMatchObject({
      success: true,
      name: "admin",
      goal: "Map admin",
      output: "Mapped the admin service.",
    });
    expect(api.outcome).toBe("failed");
    expect(JSON.parse(api.text).error).toBe(
      "Worker returned no final summary.",
    );
  });

  it("reports a stopped worker and one stopped for time as such", async () => {
    const { run, push, results } = background();
    await run(["admin", "api"]);
    results[0]?.reject(new StoppedByParentError());
    results[1]?.resolve({
      status: "stopped-for-time",
      agent: "recon-worker",
      message: "m",
    });
    await vi.waitFor(() => expect(push).toHaveBeenCalledTimes(2));
    expect(push.mock.calls.map(([m]) => m.outcome).sort()).toEqual([
      "stopped",
      "stopped-for-time",
    ]);
  });

  it("refuses workers over the concurrency cap without starting them", async () => {
    const { run, start } = background(3);
    expect(await run(["admin", "api"])).toMatchObject({
      success: false,
      failedTasks: 1,
      results: [
        { name: "admin", subagentId: "ses_admin" },
        { name: "api", error: expect.stringContaining("limit reached (4)") },
      ],
    });
    expect(start).toHaveBeenCalledTimes(1);
  });
});

describe("recon worker concurrency", () => {
  const blocking = async (subagentConcurrency?: number) => {
    const spawnBatch = vi.fn(async (_batch: unknown, _opts: unknown) => [
      { status: "fulfilled", value: "ok" },
    ]);
    const tool = spawnReconAgent({
      model: "test-model",
      toolProtocol: "direct",
      session: { id: "parent", rootPath: "/unused", targets: [] },
      subagentSpawner: { spawnBatch },
      subagentConcurrency,
    } as unknown as ToolContext);
    await tool.execute!(
      { tasks: [{ name: "a", goal: "g" }], toolCallDescription: "d" },
      { toolCallId: "call", messages: [] },
    );
    return spawnBatch.mock.calls[0]![1];
  };

  it("runs a waiting batch at the run's subagent concurrency", async () => {
    expect(await blocking(12)).toMatchObject({ concurrency: 12 });
  });

  it("falls back to the harness default", async () => {
    expect(await blocking()).toMatchObject({ concurrency: 4 });
  });
});

describe("recon worker depth", () => {
  it("starts a recon worker at parent depth + 1", async () => {
    const spawnBatch = vi.fn(async (_batch: SpawnOptions<unknown>[]) => [
      { status: "fulfilled", value: "ok" },
    ]);
    const tool = spawnReconAgent({
      model: "test-model",
      toolProtocol: "direct",
      session: {
        id: "parent",
        rootPath: "/unused",
        targets: ["https://console.example.test"],
      },
      subagentSpawner: { spawnBatch },
      subagentDepth: { depth: 0, maxDepth: 2 },
    } as unknown as ToolContext);
    await tool.execute!(
      {
        tasks: [{ name: "review", goal: "Review auth controls" }],
        toolCallDescription: "Review",
      },
      { toolCallId: "call", messages: [] },
    );
    const batch = spawnBatch.mock.calls[0]![0];
    expect(batch[0].runtime.subagentDepth).toEqual({
      depth: 1,
      maxDepth: 2,
    });
  });

  it("refuses at the depth limit without throwing out of the fan-out", async () => {
    const spawnBatch = vi.fn(async (_batch: SpawnOptions<unknown>[]) => []);
    const tool = spawnReconAgent({
      model: "test-model",
      toolProtocol: "direct",
      session: {
        id: "parent",
        rootPath: "/unused",
        targets: ["https://console.example.test"],
      },
      subagentSpawner: { spawnBatch },
      subagentDepth: { depth: 2, maxDepth: 2 },
    } as unknown as ToolContext);
    const result = await tool.execute!(
      {
        tasks: [{ name: "review", goal: "Review auth controls" }],
        toolCallDescription: "Review",
      },
      { toolCallId: "call", messages: [] },
    );
    expect(result).toMatchObject({
      success: false,
      message: expect.stringContaining("spawn_recon_agent rejected"),
    });
    expect(spawnBatch).not.toHaveBeenCalled();
  });
});

describe("recon worker credentials", () => {
  it("hands the lead's credential references to each worker, which shows their roles without a credential manager", async () => {
    const references = [
      {
        id: "c1",
        type: "username-password" as const,
        role: "billing admin",
        googleSignIn: true,
      },
    ];
    const spawnBatch = vi.fn(async () => [
      { status: "fulfilled", value: "done" },
    ]);
    const session = {
      id: "parent",
      rootPath: "/unused",
      targets: ["https://console.example.test"],
    };
    const tool = spawnReconAgent({
      model: "test-model",
      session,
      credentialReferences: references,
      subagentSpawner: { spawnBatch },
    } as unknown as ToolContext);
    await tool.execute?.(
      {
        tasks: [{ name: "billing", goal: "Map billing access" }],
        toolCallDescription: "Map billing",
      },
      { toolCallId: "call", messages: [] },
    );
    const [[[options]]] = spawnBatch.mock.calls as unknown as [
      [[SpawnOptions<unknown>]],
    ];
    expect(options.runtime.credentialReferences).toEqual(references);

    const worker = nativeAgentDefinition(
      reconWorkerConfig,
      { goal: "Map billing access" },
      "",
    );
    const input = {
      ...options.runtime,
      session,
    } as unknown as SpecializedAgentInput;
    const state = worker.createState?.(input);
    const { build } = reconWorkerConfig.prompt as {
      build: (input: object, run: unknown) => { task?: string };
    };
    const prompt = build({ goal: "Map billing access" }, state?.run);
    expect(prompt?.task).toContain(
      "- Role: billing admin; Type: username-password; Sign-in: Sign in with Google",
    );
  });
});
