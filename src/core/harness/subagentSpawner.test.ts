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
  STOP_CONFIRM_TIMEOUT_MS,
  StoppedByParentError,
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

describe("background start", () => {
  const startOpts = (parentBus: AgentEventBus, parent = "parent-session") => ({
    spec: {
      type: "pentest" as const,
      target: "https://example.com",
      objectives: ["Test"],
    },
    runtime: {
      session: { id: parent } as SessionInfo,
      model: "test-model" as AIModel,
    },
    parentBus,
    subagentId: "bg-child",
  });

  it("returns at once, tracks the child per parent until it settles, and emits each lifecycle event once", async () => {
    drain = createDrain();
    const spawner = createInProcessSubagentSpawner();
    const parentBus = new AgentEventBus();
    const events: string[] = [];
    parentBus.on("subagent-spawn", () => events.push("spawn"));
    parentBus.on("subagent-complete", ({ status }) => events.push(status));

    const handle = await spawner.start({
      ...startOpts(parentBus),
      drainGraceMs: 10_000,
    });
    expect(handle.childId).toBe("bg-child");
    expect(
      spawner.liveChildren("parent-session").map((c) => c.childId),
    ).toEqual(["bg-child"]);
    expect(spawner.liveChildren("someone-else")).toEqual([]);
    expect(events).toEqual(["spawn"]);

    drain.resolve();
    await handle.result;
    await Promise.resolve();
    expect(spawner.liveChildren()).toEqual([]);
    expect(spawner.startedChildren("parent-session")).toMatchObject([
      { childId: "bg-child", parentId: "parent-session" },
    ]);
    expect(spawner.startedChildren("another-run")).toEqual([]);
    expect(events).toEqual(["spawn", "completed"]);
  });

  it("aborts only the given parent's live children", async () => {
    drain = createDrain();
    drain.resolve();
    const spawner = createInProcessSubagentSpawner();
    let signal: AbortSignal | undefined;
    consumeHook = () => {
      const own = lastConstructorProps?.abortSignal as AbortSignal;
      signal = own;
      return new Promise((_, reject) =>
        own.addEventListener("abort", () => reject(own.reason)),
      );
    };
    const handle = await spawner.start(startOpts(new AgentEventBus()));
    await vi.waitFor(() => expect(signal).toBeDefined());

    expect(spawner.cancelLive?.("someone-else")).toEqual([]);
    expect(signal?.aborted).toBe(false);
    expect(
      spawner.cancelLive?.("parent-session").map((c) => c.childId),
    ).toEqual(["bg-child"]);
    await expect(handle.result).rejects.toThrow("Its parent agent finished");
    await Promise.resolve();
    expect(spawner.liveChildren()).toEqual([]);
  });

  it("announces a child under the id cancelLive takes, as a child of the parent session", async () => {
    drain = createDrain();
    drain.resolve();
    consumeHook = () => new Promise(() => {});
    const spawner = createInProcessSubagentSpawner();
    const parentBus = new AgentEventBus();
    const spawned: string[] = [];
    parentBus.on("subagent-spawn", (e) => spawned.push(e.subagentId));
    await spawner.start({ ...startOpts(parentBus), subagentId: "child-1" });

    expect(spawned).toEqual(["child-1"]);
    expect(
      spawner.liveChildren("parent-session").map((c) => c.childId),
    ).toEqual(spawned);
    spawner.cancelLive?.("parent-session");
  });

  it("aborts only the named child when given one", async () => {
    drain = createDrain();
    drain.resolve();
    const spawner = createInProcessSubagentSpawner();
    const signals = new Map<string, AbortSignal>();
    consumeHook = () => {
      const own = lastConstructorProps?.abortSignal as AbortSignal;
      signals.set(`child-${signals.size + 1}`, own);
      return new Promise((_, reject) =>
        own.addEventListener("abort", () => reject(own.reason)),
      );
    };
    const first = await spawner.start({
      ...startOpts(new AgentEventBus()),
      subagentId: "child-1",
    });
    await vi.waitFor(() => expect(signals.size).toBe(1));
    await spawner.start({
      ...startOpts(new AgentEventBus()),
      subagentId: "child-2",
    });
    await vi.waitFor(() => expect(signals.size).toBe(2));

    expect(spawner.cancelLive?.("someone-else", "child-1")).toEqual([]);
    expect(
      spawner.cancelLive?.("parent-session", "child-1").map((c) => c.childId),
    ).toEqual(["child-1"]);
    await expect(first.result).rejects.toBeInstanceOf(StoppedByParentError);
    expect(signals.get("child-2")?.aborted).toBe(false);
    expect(spawner.liveChildren().map((c) => c.childId)).toEqual(["child-2"]);
    spawner.cancelLive?.("parent-session");
  });

  it("releases a child whose run fails, and tracks a blocking spawn as blocking until it settles", async () => {
    drain = createDrain();
    const spawner = createInProcessSubagentSpawner();
    consumeHook = async () => {
      throw new Error("boom");
    };
    const handle = await spawner.start(startOpts(new AgentEventBus()));
    await expect(handle.result).rejects.toThrow("boom");
    await Promise.resolve();
    expect(spawner.liveChildren()).toEqual([]);

    let finish!: () => void;
    consumeHook = () =>
      new Promise((resolve) => {
        finish = () => resolve();
      });
    drain.resolve();
    const blocking = spawner.spawn(startOpts(new AgentEventBus()));
    await vi.waitFor(() =>
      expect(spawner.liveChildren("parent-session")).toEqual([
        expect.objectContaining({ childId: "bg-child", blocking: true }),
      ]),
    );
    finish();
    await blocking;
    await Promise.resolve();
    expect(spawner.liveChildren()).toEqual([]);
  });

  it("stops a blocking child by id, rejecting the spawn with StoppedByParentError", async () => {
    drain = createDrain();
    drain.resolve();
    const spawner = createInProcessSubagentSpawner();
    consumeHook = () => {
      const own = lastConstructorProps?.abortSignal as AbortSignal;
      return new Promise((_, reject) =>
        own.addEventListener("abort", () => reject(own.reason)),
      );
    };
    const blocking = spawner.spawn(startOpts(new AgentEventBus()));
    await vi.waitFor(() => expect(spawner.liveChildren()).toHaveLength(1));
    expect(
      spawner.cancelLive?.("parent-session", "bg-child").map((c) => c.childId),
    ).toEqual(["bg-child"]);
    await expect(blocking).rejects.toBeInstanceOf(StoppedByParentError);
  });

  it("marks the completion of a stopped child as stopped, and of a failed one as not", async () => {
    drain = createDrain();
    drain.resolve();
    const spawner = createInProcessSubagentSpawner();
    const bus = new AgentEventBus();
    const completions: unknown[] = [];
    bus.on("subagent-complete", ({ status, stopped }) =>
      completions.push({ status, stopped }),
    );
    consumeHook = () => {
      const own = lastConstructorProps?.abortSignal as AbortSignal;
      return new Promise((_, reject) =>
        own.addEventListener("abort", () => reject(own.reason)),
      );
    };
    const stopped = spawner.spawn(startOpts(bus));
    await vi.waitFor(() => expect(spawner.liveChildren()).toHaveLength(1));
    await spawner.stop?.("parent-session", "bg-child", "user");
    await expect(stopped).rejects.toBeInstanceOf(StoppedByParentError);
    consumeHook = async () => {
      throw new Error("boom");
    };
    await expect(spawner.spawn(startOpts(bus))).rejects.toThrow("boom");
    expect(completions).toEqual([
      { status: "failed", stopped: true },
      { status: "failed", stopped: undefined },
    ]);
  });

  describe("stop", () => {
    afterEach(() => {
      vi.useRealTimers();
    });

    function rejectOnAbort(unwind: () => Promise<void> = async () => {}) {
      return () => {
        const own = lastConstructorProps?.abortSignal as AbortSignal;
        return new Promise<void>((_, reject) =>
          own.addEventListener("abort", () =>
            unwind().then(() => reject(own.reason)),
          ),
        );
      };
    }

    it("resolves stopped only after the child has unwound", async () => {
      drain = createDrain();
      drain.resolve();
      const spawner = createInProcessSubagentSpawner();
      let unwound = false;
      let finishUnwinding: (() => void) | undefined;
      consumeHook = rejectOnAbort(
        () =>
          new Promise((resolve) => {
            finishUnwinding = () => {
              unwound = true;
              resolve();
            };
          }),
      );
      const handle = await spawner.start(startOpts(new AgentEventBus()));
      await vi.waitFor(() => expect(consumeStarted).toBe(true));

      let outcome: unknown;
      const stopping = spawner
        .stop?.("parent-session", "bg-child", "user")
        .then((o) => {
          outcome = o;
        });
      await vi.waitFor(() => expect(finishUnwinding).toBeDefined());
      await new Promise((resolve) => setTimeout(resolve, 10));
      expect(outcome).toBeUndefined();
      finishUnwinding?.();
      await stopping;

      expect(unwound).toBe(true);
      expect(outcome).toEqual({ status: "stopped" });
      await expect(handle.result).rejects.toThrow("Stopped by a user");
      expect(spawner.liveChildren()).toEqual([]);
    });

    it("reports stopping when the child does not unwind within the bound", async () => {
      drain = createDrain();
      drain.resolve();
      const spawner = createInProcessSubagentSpawner();
      consumeHook = rejectOnAbort(() => new Promise(() => {}));
      await spawner.start(startOpts(new AgentEventBus()));
      await vi.waitFor(() => expect(consumeStarted).toBe(true));

      vi.useFakeTimers();
      let settled = false;
      const outcome = spawner
        .stop?.("parent-session", "bg-child", "parent")
        .finally(() => {
          settled = true;
        });
      await vi.advanceTimersByTimeAsync(STOP_CONFIRM_TIMEOUT_MS - 1);
      expect(settled).toBe(false);
      await vi.advanceTimersByTimeAsync(1);
      await expect(outcome).resolves.toEqual({ status: "stopping" });
    });

    it("reports a child that already settled as already finished, only to its own parent", async () => {
      drain = createDrain();
      drain.resolve();
      const spawner = createInProcessSubagentSpawner();
      const handle = await spawner.start(startOpts(new AgentEventBus()));
      await handle.result;
      await Promise.resolve();

      await expect(
        spawner.stop?.("parent-session", "bg-child", "parent"),
      ).resolves.toEqual({ status: "already finished" });
      await expect(
        spawner.stop?.("someone-else", "bg-child", "parent"),
      ).resolves.toEqual({ status: "not_found" });
    });

    it("reports a child of another parent, or no child, as not found and leaves it running", async () => {
      drain = createDrain();
      drain.resolve();
      const spawner = createInProcessSubagentSpawner();
      consumeHook = rejectOnAbort();
      const handle = await spawner.start(startOpts(new AgentEventBus()));
      await vi.waitFor(() => expect(consumeStarted).toBe(true));

      await expect(
        spawner.stop?.("someone-else", "bg-child", "parent"),
      ).resolves.toEqual({ status: "not_found" });
      await expect(
        spawner.stop?.("parent-session", "never-started", "parent"),
      ).resolves.toEqual({ status: "not_found" });
      expect(spawner.liveChildren()).toHaveLength(1);

      await expect(
        spawner.stop?.("parent-session", "bg-child", "parent"),
      ).resolves.toEqual({ status: "stopped" });
      await expect(handle.result).rejects.toBeInstanceOf(StoppedByParentError);
    });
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
