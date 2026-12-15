import { afterEach, describe, expect, it, vi } from "vitest";

let constructorError: Error | undefined;
let drain: { promise: Promise<void>; resolve: () => void };
let consumeStarted = false;
let consumeHook: (() => Promise<void>) | undefined;
let lastConstructorProps: Record<string, unknown> | undefined;

vi.mock("./agentRunner", () => ({
  createAgentFromConfig: (
    _config: unknown,
    _input: unknown,
    props: Record<string, unknown>,
  ) => {
    lastConstructorProps = props;
    if (constructorError) throw constructorError;
    const agent = {
      drained: Promise.resolve(),
      async consume() {
        consumeStarted = true;
        await consumeHook?.();
        agent.drained = drain.promise;
        return { findings: [], objectiveResults: [] };
      },
    };
    return agent;
  },
}));

import type { AIModel } from "../ai";
import {
  createNativeRolloutEvidenceCapture,
  withNativeRolloutEvidenceModel,
} from "../ai/native-rollout-evidence";
import { createOpaqueActorRef } from "../checks";
import { AgentEventBus } from "../eventBus";
import type { SessionInfo } from "../session";
import { deriveSwarmCheck } from "../session/persistence";
import type { PlaywrightMcpSession } from "../tools";
import { inProcessSeams } from "../workflows/seams";
import {
  createInProcessSubagentSpawner,
  inProcessSubagentSpawner,
  runSpawnedPentestWorker,
} from "./subagentSpawner";
import type { AgentHooks } from "./types";

function createDrain() {
  let resolve!: () => void;
  const promise = new Promise<void>((done) => {
    resolve = done;
  });
  return { promise, resolve };
}

function spawn(parentBus: AgentEventBus) {
  return inProcessSubagentSpawner.spawn({
    spec: {
      type: "pentest",
      target: "https://example.com",
      objectives: ["Test"],
    },
    runtime: {
      session: {} as SessionInfo,
      model: "test-model" as AIModel,
    },
    parentBus,
    subagentId: "child-session",
    drainGraceMs: 10_000,
  });
}

afterEach(() => {
  constructorError = undefined;
  consumeStarted = false;
  consumeHook = undefined;
  lastConstructorProps = undefined;
  vi.restoreAllMocks();
});

describe("inProcessSubagentSpawner", () => {
  it("attributes child model calls to the exact parent tool invocation", async () => {
    drain = createDrain();
    drain.resolve();
    const envelopes: Array<{
      sessionId?: string;
      parent?: { sessionId: string; toolCallId: string };
    }> = [];
    const capture = createNativeRolloutEvidenceCapture({
      enabled: true,
      runId: "run-nested-spawn",
      sink: {
        write: (envelope) => {
          envelopes.push(envelope);
        },
      },
    });
    consumeHook = async () => {
      const base = {
        specificationVersion: "v3" as const,
        provider: "fixture",
        modelId: "fixture-model",
        supportedUrls: {},
        doGenerate: async () => ({
          content: [{ type: "text" as const, text: "done" }],
          finishReason: { unified: "stop" as const, raw: "stop" },
          usage: {
            inputTokens: {
              total: 1,
              noCache: 1,
              cacheRead: 0,
              cacheWrite: 0,
            },
            outputTokens: { total: 1, text: 1, reasoning: 0 },
          },
          warnings: [],
        }),
        doStream: vi.fn(),
      };
      await withNativeRolloutEvidenceModel(base, {
        requestedModelId: "fixture-model",
        operationKind: "agent.stream",
        sessionId: "untrusted-alias",
      }).doGenerate({ prompt: [] });
    };

    await capture.run(() =>
      inProcessSubagentSpawner.spawn({
        spec: {
          type: "pentest",
          target: "https://example.com",
          objectives: ["Test"],
        },
        runtime: {
          session: { id: "ses-root" } as SessionInfo,
          model: "test-model" as AIModel,
        },
        subagentId: "ses-child",
        parentSessionId: "ses-root",
        parentToolCallId: "call-spawn-child",
      }),
    );
    await capture.flush();

    expect(envelopes).toEqual([
      expect.objectContaining({
        sessionId: "ses-child",
        parent: {
          sessionId: "ses-root",
          toolCallId: "call-spawn-child",
        },
      }),
    ]);
  });

  it("waits for the drain created by consume before emitting completion", async () => {
    drain = createDrain();
    const parentBus = new AgentEventBus();
    const completions: string[] = [];
    parentBus.on("subagent-complete", ({ status }) => completions.push(status));

    const spawning = spawn(parentBus);
    await vi.waitFor(() => {
      expect(consumeStarted).toBe(true);
      expect(completions).toEqual([]);
    });

    drain.resolve();
    await spawning;

    expect(completions).toEqual(["completed"]);
  });

  it("emits a failed completion when child construction fails", async () => {
    drain = createDrain();
    constructorError = new Error("construction failed");
    const parentBus = new AgentEventBus();
    const lifecycle: string[] = [];
    parentBus.on("subagent-spawn", () => lifecycle.push("spawn"));
    parentBus.on("subagent-complete", ({ status }) => lifecycle.push(status));

    await expect(spawn(parentBus)).rejects.toThrow("construction failed");

    expect(lifecycle).toEqual(["spawn", "failed"]);
  });

  it("names the launching tool call on subagent-spawn only when one is given", async () => {
    drain = createDrain();
    constructorError = new Error("construction failed");
    const parentBus = new AgentEventBus();
    const spawns: Record<string, unknown>[] = [];
    parentBus.on("subagent-spawn", (event) => spawns.push({ ...event }));
    const spawnChild = (parentToolCallId?: string) =>
      inProcessSubagentSpawner.spawn({
        spec: {
          type: "pentest",
          target: "https://example.com",
          objectives: ["Test"],
        },
        runtime: {
          session: {} as SessionInfo,
          model: "test-model" as AIModel,
        },
        parentBus,
        subagentId: "child-session",
        ...(parentToolCallId ? { parentToolCallId } : {}),
      });

    await expect(spawnChild("call-spawn")).rejects.toThrow();
    await expect(spawnChild()).rejects.toThrow();

    expect(spawns[0]).toMatchObject({ parentToolCallId: "call-spawn" });
    expect(spawns[1]).not.toHaveProperty("parentToolCallId");
  });

  it("emits a failed completion when the error callback fails", async () => {
    drain = createDrain();
    constructorError = new Error("construction failed");
    const parentBus = new AgentEventBus();
    const completions: string[] = [];
    parentBus.on("subagent-complete", ({ status }) => completions.push(status));

    await expect(
      inProcessSubagentSpawner.spawn({
        spec: {
          type: "pentest",
          target: "https://example.com",
          objectives: ["Test"],
        },
        runtime: {
          session: {} as SessionInfo,
          model: "test-model" as AIModel,
        },
        parentBus,
        subagentId: "child-session",
        onError: () => {
          throw new Error("callback failed");
        },
      }),
    ).rejects.toThrow("callback failed");

    expect(completions).toEqual(["failed"]);
  });
});

describe("createInProcessSubagentSpawner", () => {
  it("mints child ids through a custom SessionIdFactory instead of the random default", async () => {
    drain = createDrain();
    const parentBus = new AgentEventBus();
    const completions: { subagentId: string; status: string }[] = [];
    parentBus.on("subagent-complete", (e) => completions.push(e));

    const newSessionId = vi.fn(
      (name: string, ordinal: number) => `custom-${name}-${ordinal}`,
    );
    const spawner = createInProcessSubagentSpawner({ ids: { newSessionId } });

    await spawner.spawn({
      spec: {
        type: "pentest",
        target: "https://example.com",
        objectives: ["Test"],
      },
      runtime: { session: {} as SessionInfo, model: "test-model" as AIModel },
      parentBus,
      subagentName: "worker",
    });

    expect(newSessionId).toHaveBeenCalledWith("worker", 0);
    expect(completions).toEqual([
      { subagentId: "custom-worker-0", status: "completed" },
    ]);
  });

  it("reattaches the browser session by scope when the spec omits one", async () => {
    drain = createDrain();
    const parentBus = new AgentEventBus();
    const fakeSession = { id: "shared" } as unknown as PlaywrightMcpSession;
    const forChild = vi.fn(() => fakeSession);
    const spawner = createInProcessSubagentSpawner({
      browser: { forChild },
    });

    await spawner.spawn({
      spec: {
        type: "pentest",
        target: "https://example.com",
        objectives: ["Test"],
      },
      runtime: { session: {} as SessionInfo, model: "test-model" as AIModel },
      parentBus,
      subagentId: "child-session",
    });

    expect(forChild).toHaveBeenCalledWith({
      subagentId: "child-session",
      subagentName: undefined,
    });
    expect(lastConstructorProps?.browserSession).toBe(fakeSession);
  });

  it("checks the provider's child browser before publishing a worker result", async () => {
    drain = createDrain();
    const browser = {} as PlaywrightMcpSession;
    const spawner = createInProcessSubagentSpawner({
      browser: { forChild: () => browser },
    });
    const expectedActorRef = createOpaqueActorRef("A");
    const target = "https://example.com";
    const objectives = ["Test"];
    const onConsumed = vi.fn();
    const probe = vi.fn(async () => ({
      status: "authenticated" as const,
      actorRef: expectedActorRef,
    }));
    probe.mockResolvedValueOnce({
      status: "authenticated",
      actorRef: expectedActorRef,
    });
    probe.mockResolvedValueOnce({
      status: "authenticated",
      actorRef: createOpaqueActorRef("B"),
    });
    await expect(
      spawner.spawn({
        spec: { type: "pentest", target, objectives },
        runtime: { session: {} as SessionInfo, model: "test-model" as AIModel },
        actorHandoff: {
          expectedActorRef,
          checkKey: deriveSwarmCheck({
            target,
            objectives,
            checkAssignment: { actorId: expectedActorRef },
          }),
          probe,
        },
        onConsumed,
      }),
    ).rejects.toMatchObject({
      handoff: {
        failureKind: "identity_mismatch",
        result: { verdict: "blocked" },
      },
    });
    expect(probe.mock.calls).toEqual([[browser], [browser]]);
    expect(onConsumed).not.toHaveBeenCalled();
  });

  it("leaves an explicit browserSession on the spec untouched", async () => {
    drain = createDrain();
    const parentBus = new AgentEventBus();
    const explicitSession = {
      id: "explicit",
    } as unknown as PlaywrightMcpSession;
    const forChild = vi.fn(
      () => ({ id: "unused" }) as unknown as PlaywrightMcpSession,
    );
    const spawner = createInProcessSubagentSpawner({
      browser: { forChild },
    });

    await spawner.spawn({
      spec: {
        type: "pentest",
        target: "https://example.com",
        objectives: ["Test"],
        browserSession: explicitSession,
      },
      runtime: { session: {} as SessionInfo, model: "test-model" as AIModel },
      parentBus,
      subagentId: "child-session",
    });

    expect(forChild).not.toHaveBeenCalled();
    expect(lastConstructorProps?.browserSession).toBe(explicitSession);
  });
});

describe("runSpawnedPentestWorker — standalone, no InProcessSubagentSpawner involved", () => {
  it("constructs TargetedPentestAgent through the caller's own AgentHooks and returns consume()'s result unchanged", async () => {
    drain = createDrain();
    drain.resolve();
    const backends = {
      __sentinel: "standalone-backends",
    } as unknown as AgentHooks["backends"];

    const result = await runSpawnedPentestWorker(
      { target: "https://example.com", objectives: ["Test"] },
      {
        model: "test-model" as AIModel,
        session: {} as SessionInfo,
        hooks: { backends },
        seams: inProcessSeams(),
      },
    );

    expect(lastConstructorProps?.backends).toBe(backends);
    expect(result).toEqual({ findings: [], objectiveResults: [] });
  });
});

describe("inProcessSubagentSpawner — pentest — delegates to runSpawnedPentestWorker", () => {
  it("still constructs the agent with the same fields the old inline construction used", async () => {
    drain = createDrain();
    drain.resolve();
    const parentBus = new AgentEventBus();
    const languageModelMiddleware = {
      __sentinel: "mw",
    } as unknown as AgentHooks["languageModelMiddleware"];

    await inProcessSubagentSpawner.spawn({
      spec: {
        type: "pentest",
        target: "https://example.com",
        objectives: ["Test"],
        context: "ctx",
        role: "worker",
      },
      runtime: {
        session: {} as SessionInfo,
        model: "test-model" as AIModel,
        languageModelMiddleware,
      },
      parentBus,
      subagentId: "child-session",
    });

    expect(lastConstructorProps).toMatchObject({
      target: "https://example.com",
      objectives: ["Test"],
      context: "ctx",
      role: "worker",
      subagentId: "child-session",
      languageModelMiddleware,
    });
  });
});

it.each([
  "parent",
  "child",
  "child-only",
])("standalone worker preserves %s cancellation", async (source) => {
  drain = createDrain();
  drain.resolve();
  const parent = new AbortController();
  const child = new AbortController();
  await runSpawnedPentestWorker(
    { target: "https://example.com", objectives: ["Test"] },
    {
      model: "test",
      session: {} as SessionInfo,
      hooks: {},
      abortSignal: source === "child-only" ? undefined : parent.signal,
      seams: inProcessSeams({
        hooksForItem: () => ({ abortSignal: child.signal }),
      }),
    },
  );
  const signal = lastConstructorProps?.abortSignal as AbortSignal;
  expect(signal.aborted).toBe(false);
  (source === "parent" ? parent : child).abort("cancelled");
  expect(signal.aborted).toBe(true);
  expect(signal.reason).toBe("cancelled");
});
