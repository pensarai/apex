import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ModelMessage } from "ai";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

type Execution = (signal: AbortSignal) => Promise<unknown>;
const runs: { messages?: ModelMessage[]; inbound: InboundMessage[] }[] = [];
const depths: unknown[] = [];
const eventsSeen: unknown[] = [];
let script: Execution[] = [];
/** How long each constructed agent takes to finish saving after it returns, in construction order. */
let saving: Promise<void>[] = [];
let constructed = 0;
/** Whether each constructed agent's last save of its history failed, in construction order. */
let saveFails: boolean[] = [];

vi.mock("./agentRunner", () => ({
  createAgentFromConfig: (
    _config: unknown,
    _input: unknown,
    props: {
      subagentId: string;
      messages?: ModelMessage[];
      abortSignal: AbortSignal;
      eventBus: AgentEventBus;
      subagentDepth?: unknown;
      recordedEvents?: unknown;
    },
  ) => {
    constructed++;
    depths.push(props.subagentDepth);
    eventsSeen.push(props.recordedEvents);
    // Registered at construction, as a local OffensiveSecurityAgent does.
    const inbox = new InProcessInbox(() => false);
    const unregister = registerInbox(props.subagentId, inbox);
    return {
      drained: saving.shift() ?? Promise.resolve(),
      historySaveFailed: saveFails.shift() ?? false,
      async consume() {
        try {
          const inbound = await inbox.drain({ wait: false, mode: "all" });
          runs.push({ messages: props.messages, inbound });
          props.eventBus.emit("text-delta", {
            text: `output ${runs.length}`,
            subagentId: props.subagentId,
          });
          const next = script.shift();
          if (!next) throw new Error("no execution scripted");
          return await next(props.abortSignal);
        } finally {
          unregister();
        }
      },
    };
  },
}));

import { AgentEventBus } from "../eventBus";
import type { SessionInfo } from "../session";
import type { InboundMessage } from "./inbox";
import { InProcessInbox, registerInbox } from "./inProcessInbox";
import {
  createInProcessSubagentSpawner,
  type SpawnOptions,
  type SubagentSpawner,
} from "./subagentSpawner";

type Spawner = ReturnType<typeof createInProcessSubagentSpawner> &
  Required<Pick<SubagentSpawner, "stop" | "cancelLive">>;

const PARENT = "ses_parent";
const CHILD = "ses_child";
let rootPath: string;
let reports: InboundMessage[];
let unregisterParent: () => void;

const answer =
  (value: unknown): Execution =>
  async () =>
    value;
const failure =
  (message: string): Execution =>
  async () => {
    throw new Error(message);
  };
const untilStopped: Execution = (signal) =>
  new Promise((_, reject) => {
    if (signal.aborted) reject(signal.reason);
    signal.addEventListener("abort", () => reject(signal.reason), {
      once: true,
    });
  });

function options(): SpawnOptions {
  return {
    spec: { type: "agent", agent: "recon-worker", task: "Map it.", input: {} },
    runtime: {
      session: { id: PARENT, rootPath } as SessionInfo,
      model: "test-model",
    },
    parentSessionId: PARENT,
    subagentId: CHILD,
    subagentName: "mapper",
  };
}

function message(text: string): InboundMessage {
  return {
    id: `msg_${text}`,
    origin: "agent",
    from: { sessionId: PARENT, relation: "parent" },
    text,
    createdAt: "2026-12-14T00:00:00Z",
  };
}

function saveHistory(messages: ModelMessage[], childId = CHILD) {
  const dir = join(rootPath, "subagents", childId);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "messages.json"), JSON.stringify(messages));
}

async function finishedChild(first: Execution) {
  const spawner = createInProcessSubagentSpawner() as Spawner;
  script = [first];
  const { result } = await spawner.start(options());
  await result.catch(() => {});
  return spawner;
}

type Report = Extract<InboundMessage, { origin: "subagent-completed" }>;

async function nextReport(): Promise<Report> {
  await vi.waitFor(() => expect(reports.length).toBeGreaterThan(0));
  const report = reports.shift();
  if (report?.origin !== "subagent-completed")
    throw new Error("expected a completion");
  return report;
}

beforeEach(() => {
  rootPath = mkdtempSync(join(tmpdir(), "apex-continue-"));
  runs.length = 0;
  saving = [];
  saveFails = [];
  constructed = 0;
  reports = [];
  const parentInbox = new InProcessInbox(() => false);
  parentInbox.push = (m) => {
    reports.push(m);
  };
  unregisterParent = registerInbox(PARENT, parentInbox);
  // What a finished child's run saved; a test that needs another history saves its own.
  for (const childId of [CHILD, "ses_other_child"])
    saveHistory([{ role: "user", content: "Map it." }], childId);
});

afterEach(() => {
  unregisterParent();
  rmSync(rootPath, { recursive: true, force: true });
});

describe("continuing a finished child in-process", () => {
  it("runs a completed child again from its saved history, message first, and reports once as its first continuation", async () => {
    const spawner = await finishedChild(answer({ summary: "mapped /" }));
    saveHistory([
      { role: "user", content: "Map it." },
      {
        role: "assistant",
        content: [
          {
            type: "tool-call",
            toolCallId: "c1",
            toolName: "execute_command",
            input: {},
          },
        ],
      },
    ]);
    script = [answer({ summary: "mapped /admin" })];

    await expect(
      spawner.continue(PARENT, CHILD, message("Now map /admin."), {
        concurrency: 4,
      }),
    ).resolves.toEqual({ continued: true, generation: 1 });
    const report = await nextReport();

    expect(runs[1].messages?.at(-1)).toMatchObject({
      role: "tool",
      content: [{ toolCallId: "c1", output: { type: "error-text" } }],
    });
    expect(runs[1].inbound.map((m) => [m.origin, m.text])).toEqual([
      ["agent", "Now map /admin."],
    ]);
    expect(report).toMatchObject({
      id: `${CHILD}:completion:1`,
      origin: "subagent-completed",
      from: { sessionId: CHILD, name: "mapper" },
      outcome: "completed",
      generation: 1,
    });
    expect(JSON.parse(report.text)).toEqual({
      success: true,
      agent: "recon-worker",
      subagentId: CHILD,
      output: "output 2",
      result: { summary: "mapped /admin" },
    });
    expect(spawner.startedChildren(PARENT)[0]?.ended).toEqual({
      outcome: "completed",
    });
  });

  it("continues a failed child with only the message, and reports a failure as failed", async () => {
    const spawner = await finishedChild(failure("model unavailable"));
    expect(spawner.startedChildren(PARENT)[0]?.ended).toEqual({
      outcome: "failed",
    });
    script = [failure("still unavailable")];
    await spawner.continue(PARENT, CHILD, message("Try again."), {
      concurrency: 4,
    });
    const report = await nextReport();
    expect(runs[1].inbound.map((m) => m.text)).toEqual(["Try again."]);
    expect(report.outcome).toBe("failed");
    expect(JSON.parse(report.text)).toMatchObject({
      success: false,
      error: "still unavailable",
    });
  });

  it.each([
    "parent",
    "user",
  ] as const)("continues a child stopped by its %s", async (stoppedBy) => {
    const spawner = createInProcessSubagentSpawner() as Spawner;
    script = [untilStopped];
    await spawner.start(options());
    await vi.waitFor(() => expect(runs).toHaveLength(1));
    await expect(spawner.stop(PARENT, CHILD, stoppedBy)).resolves.toEqual({
      status: "stopped",
    });
    expect(spawner.startedChildren(PARENT)[0]?.ended).toEqual({
      outcome: "stopped",
      stoppedBy,
    });

    script = [answer("done")];
    await expect(
      spawner.continue(PARENT, CHILD, message("Finish up."), {
        concurrency: 4,
      }),
    ).resolves.toEqual({ continued: true, generation: 1 });
    expect((await nextReport()).outcome).toBe("completed");
    expect(runs[1].inbound.map((m) => m.text)).toEqual(["Finish up."]);
  });

  it("starts one execution for two messages to a finished child, and the next continuation is a new generation", async () => {
    const spawner = await finishedChild(answer("first"));
    script = [answer("second"), answer("third")];
    const [first, second] = await Promise.all([
      spawner.continue(PARENT, CHILD, message("one"), { concurrency: 4 }),
      spawner.continue(PARENT, CHILD, message("two"), { concurrency: 4 }),
    ]);
    expect(first).toEqual({ continued: true, generation: 1 });
    expect(second).toEqual({ continued: false, generation: 1 });
    await nextReport();
    expect(runs).toHaveLength(2);
    expect(runs[1].inbound.map((m) => m.text)).toEqual(["one", "two"]);

    await spawner.continue(PARENT, CHILD, message("three"), {
      concurrency: 4,
    });
    expect((await nextReport()).id).toBe(`${CHILD}:completion:2`);
    expect(runs).toHaveLength(3);
  });

  it("refuses a child of another parent, one over the concurrency cap, and every child once its parent has finished", async () => {
    const spawner = await finishedChild(answer("first"));
    await expect(
      spawner.continue("ses_other", CHILD, message("hi"), { concurrency: 4 }),
    ).resolves.toEqual({
      refused: `Session ${CHILD} was not started by this run, so it cannot be continued here.`,
    });

    script = [untilStopped];
    const busy = await spawner.start({ ...options(), subagentId: "ses_busy" });
    await expect(
      spawner.continue(PARENT, CHILD, message("hi"), { concurrency: 1 }),
    ).resolves.toEqual({
      refused:
        "Concurrent subagent limit reached (1). Do not retry; wait for a completion message.",
    });

    spawner.cancelLive(PARENT);
    await busy.result.catch(() => {});
    await expect(
      spawner.continue(PARENT, CHILD, message("hi"), { concurrency: 4 }),
    ).resolves.toMatchObject({ refused: expect.any(String) });
    expect(runs).toHaveLength(2);
  });

  it("hands a continued child the events its earlier runs logged, for its trackers to replay", async () => {
    eventsSeen.length = 0;
    const logged = [
      {
        event: "tool-result",
        payload: {
          toolCallId: "c1",
          toolName: "http_request",
          result: { status: 200 },
        },
      },
    ];
    const spawner = await finishedChild(answer("first"));
    writeFileSync(
      join(rootPath, "subagents", CHILD, "events.jsonl"),
      `${logged.map((line) => JSON.stringify(line)).join("\n")}\n`,
    );
    script = [answer("second")];
    await spawner.continue(PARENT, CHILD, message("again"), { concurrency: 4 });
    await nextReport();
    expect(eventsSeen).toEqual([undefined, logged]);
  });

  it("refuses to continue a child whose event log cannot be read", async () => {
    const spawner = await finishedChild(answer("first"));
    writeFileSync(
      join(rootPath, "subagents", CHILD, "events.jsonl"),
      "{ not json\n",
    );
    script = [answer("second")];
    await expect(
      spawner.continue(PARENT, CHILD, message("again"), { concurrency: 4 }),
    ).resolves.toEqual({
      refused: `Session ${CHILD} cannot be continued: its saved history could not be read or its last save failed. Start a new agent for this work.`,
    });
    expect(constructed).toBe(1);
  });

  it("continues a child at the depth it was spawned at", async () => {
    depths.length = 0;
    const spawner = createInProcessSubagentSpawner() as Spawner;
    script = [answer("first"), answer("second")];
    const subagentDepth = { depth: 1, maxDepth: 2 };
    await spawner
      .start({ ...options(), runtime: { ...options().runtime, subagentDepth } })
      .then(({ result }) => result);
    await spawner.continue(PARENT, CHILD, message("again"), {
      concurrency: 4,
    });
    await nextReport();
    expect(depths).toEqual([subagentDepth, subagentDepth]);
  });

  it("emits one subagent-spawn for a child, however often it is continued", async () => {
    const parentBus = new AgentEventBus();
    const spawns: string[] = [];
    parentBus.on("subagent-spawn", (e) => spawns.push(e.subagentId));
    const spawner = createInProcessSubagentSpawner() as Spawner;
    script = [answer("first"), answer("second")];
    await spawner
      .start({ ...options(), parentBus })
      .then(({ result }) => result);
    await spawner.continue(PARENT, CHILD, message("again"), {
      concurrency: 4,
    });
    await nextReport();
    expect(spawns).toEqual([CHILD]);
  });

  it("waits for the previous run to finish saving before it reloads the history", async () => {
    let saved!: () => void;
    saving = [new Promise<void>((resolve) => (saved = resolve))];
    const spawner = await finishedChild(answer("early answer"));
    saveHistory([{ role: "user", content: "Map it." }]);
    script = [answer("second")];
    const continued = spawner.continue(PARENT, CHILD, message("next"), {
      concurrency: 4,
    });
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(runs).toHaveLength(1);

    saveHistory([
      { role: "user", content: "Map it." },
      { role: "assistant", content: "the final step" },
    ]);
    saved();
    await expect(continued).resolves.toEqual({
      continued: true,
      generation: 1,
    });
    await nextReport();
    expect(runs[1].messages?.at(-1)).toEqual({
      role: "assistant",
      content: "the final step",
    });
  });

  it("runs a continuation without the first run's hooks or a signal it already spent", async () => {
    const firstRun = new AbortController();
    const onConsumed = vi.fn(() => firstRun.abort());
    const spawner = createInProcessSubagentSpawner() as Spawner;
    const unlessAborted =
      (value: unknown): Execution =>
      async (signal) => {
        if (signal.aborted) throw new Error("aborted at its first step");
        return value;
      };
    script = [unlessAborted("first")];
    await spawner
      .start({
        ...options(),
        runtime: { ...options().runtime, abortSignal: firstRun.signal },
        onConsumed,
        onError: onConsumed,
      })
      .then(({ result }) => result);
    script = [unlessAborted("second")];
    await spawner.continue(PARENT, CHILD, message("again"), {
      concurrency: 4,
    });
    expect((await nextReport()).outcome).toBe("completed");
    expect(onConsumed).toHaveBeenCalledTimes(1);
  });

  it.each([
    [
      "is stopped",
      (_spawner: Spawner, parentRun: AbortController) => parentRun.abort(),
    ],
    ["finishes", (spawner: Spawner) => spawner.cancelLive(PARENT)],
  ] as const)("does not start a continuation whose parent %s while the previous run is still saving", async (_, end) => {
    saving = [new Promise<void>(() => {})];
    const spawner = await finishedChild(answer("early answer"));
    const parentRun = new AbortController();
    script = [answer("second")];
    const continued = spawner.continue(PARENT, CHILD, message("next"), {
      concurrency: 4,
      abortSignal: parentRun.signal,
    });
    await new Promise((resolve) => setTimeout(resolve, 20));
    end(spawner, parentRun);
    await expect(continued).resolves.toEqual({
      refused: `Session ${CHILD} was not continued: this run is stopping.`,
    });
    expect(constructed).toBe(1);
    expect(reports).toHaveLength(0);
  });

  it("stops a continuation with the run that continued it", async () => {
    const spawner = await finishedChild(answer("first"));
    const parentRun = new AbortController();
    script = [untilStopped];
    await spawner.continue(PARENT, CHILD, message("next"), {
      concurrency: 4,
      abortSignal: parentRun.signal,
    });
    await vi.waitFor(() => expect(runs).toHaveLength(2));
    parentRun.abort(new Error("the parent was stopped"));
    const report = await nextReport();
    expect(report.outcome).toBe("failed");
    expect(JSON.parse(report.text)).toMatchObject({
      error: "the parent was stopped",
    });
  });

  it("reports a continued child its spawner classifies as failed as a failure, keeping its result", async () => {
    const spawner = createInProcessSubagentSpawner() as Spawner;
    script = [answer({ success: true })];
    await spawner
      .start({
        ...options(),
        resolveStatus: (r) =>
          (r as { success: boolean }).success ? "completed" : "failed",
      })
      .then(({ result }) => result);
    script = [answer({ success: false, authBarrier: "captcha" })];
    await spawner.continue(PARENT, CHILD, message("again"), {
      concurrency: 4,
    });
    const report = await nextReport();
    expect(report.outcome).toBe("failed");
    expect(JSON.parse(report.text)).toMatchObject({
      success: false,
      result: { success: false, authBarrier: "captcha" },
    });
  });

  it("counts a continuation that is still starting against the background cap", async () => {
    const spawner = createInProcessSubagentSpawner() as Spawner;
    script = [answer("a"), answer("b")];
    for (const subagentId of [CHILD, "ses_other_child"])
      await spawner
        .start({ ...options(), subagentId })
        .then(({ result }) => result);
    script = [untilStopped, untilStopped];
    const outcomes = await Promise.all([
      spawner.continue(PARENT, CHILD, message("one"), { concurrency: 1 }),
      spawner.continue(PARENT, "ses_other_child", message("two"), {
        concurrency: 1,
      }),
    ]);
    expect(outcomes).toEqual([
      { continued: true, generation: 1 },
      {
        refused:
          "Concurrent subagent limit reached (1). Do not retry; wait for a completion message.",
      },
    ]);
    spawner.cancelLive(PARENT);
  });

  it("keeps nothing to continue a child with for a parent that has no inbox", async () => {
    const spawner = createInProcessSubagentSpawner() as Spawner;
    script = [answer("pages")];
    await spawner
      .start({ ...options(), parentSessionId: "app:web" })
      .then(({ result }) => result);
    const unregister = registerInbox(
      "app:web",
      new InProcessInbox(() => false),
    );
    try {
      await expect(
        spawner.continue("app:web", CHILD, message("hi"), { concurrency: 4 }),
      ).resolves.toEqual({
        refused: `Session ${CHILD} was not started by this run, so it cannot be continued here.`,
      });
    } finally {
      unregister();
    }
    expect(runs).toHaveLength(1);
  });

  it.each([
    [
      "its saved history cannot be read",
      () => {
        const path = join(rootPath, "subagents", CHILD, "messages.json");
        writeFileSync(path, "{ not json");
      },
    ],
    ["its last save failed", () => saveFails.unshift(true)],
  ])("refuses to continue a child when %s, before running it again", async (_, breakIt) => {
    breakIt();
    const spawner = await finishedChild(answer("first"));
    script = [answer("second")];
    await expect(
      spawner.continue(PARENT, CHILD, message("again"), { concurrency: 4 }),
    ).resolves.toEqual({
      refused: `Session ${CHILD} cannot be continued: its saved history could not be read or its last save failed. Start a new agent for this work.`,
    });
    expect(constructed).toBe(1);
    expect(reports).toHaveLength(0);
  });

  it("refuses to continue a child that was not spawned by name, without starting it", async () => {
    const spawner = createInProcessSubagentSpawner() as Spawner;
    const typed = {
      ...options(),
      spec: { type: "finding-judge", judgeInput: {} } as never,
    };
    await spawner.start(typed).then(({ result }) => result.catch(() => {}));
    await expect(
      spawner.continue(PARENT, CHILD, message("hi"), { concurrency: 4 }),
    ).resolves.toEqual({
      refused:
        "finding-judge could not be continued: Only an agent spawned by name can be continued.",
    });
    expect(runs).toHaveLength(0);
    expect(reports).toHaveLength(0);
  });
});
