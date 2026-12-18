import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ModelMessage } from "ai";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { buildSessionWorkspaceSection } from "../harness";
import type { AgentInbox } from "../harness/inbox";
import { openSqliteRunStore } from "../runtime/sqliteRunStore";
import type { SessionInfo } from "../session";

const sessions = vi.hoisted(() => new Map<string, unknown>());
const runAgent = vi.hoisted(() => vi.fn());
const sessionRoot = vi.hoisted(() => ({ next: "" }));

vi.mock("../session", () => ({
  create: async (input: Record<string, unknown> & { id: string }) => {
    const rootPath = sessionRoot.next;
    const session = {
      ...input,
      rootPath,
      findingsPath: `${rootPath}/findings`,
      scratchpadPath: `${rootPath}/scratchpad`,
      pocsPath: `${rootPath}/pocs`,
      logsPath: `${rootPath}/logs`,
    };
    sessions.set(input.id, session);
    return session;
  },
  get: async (id: string) => sessions.get(id),
}));
vi.mock("./offesecAgent", () => ({ runOffensiveSecurityAgent: runAgent }));
vi.mock("../runtime/runRecoveryPlan", async (load) => {
  const plan = await load<typeof import("../runtime/runRecoveryPlan")>();
  return { ...plan, planRunRecovery: vi.fn(plan.planRunRecovery) };
});

import { planRunRecovery } from "../runtime/runRecoveryPlan";
import {
  RunRecoveryBlockedError,
  resumeRecordedAgent,
  runRecordedAgent,
} from "./recordedRun";

type Store = Awaited<ReturnType<typeof openSqliteRunStore>>;
type AgentInput = {
  session: SessionInfo;
  activeTools: string[];
  agentCwd: string;
  messages?: ModelMessage[];
  systemPrompt?: string;
  inbox: AgentInbox;
  abortSignal: AbortSignal;
  contextRecorder: {
    checkpoint(input: { messages: unknown[]; system?: string }): Promise<void>;
  };
};

const RUN_RESULT = { streamResult: {}, session: {} } as never;
let dirs: string[];
let store: Store;

function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  dirs.push(dir);
  return dir;
}

function spec(runId: string) {
  return {
    schemaVersion: 1,
    configVersion: 1,
    runId,
    prompt: "Request the target homepage once and summarize the response.",
    target: "http://127.0.0.1:8080",
    model: "claude-sonnet-5-5",
    activeTools: ["read_file"],
    environment: { kind: "local", cwd: tempDir("continue-cwd-") },
    scope: {
      version: 1,
      allowedHosts: ["127.0.0.1"],
      allowedPorts: [8080],
      strictScope: true,
      allowDestructiveActions: false,
      allowRateLimitTesting: false,
    },
    credentialRefs: [],
  };
}

async function admit(runId: string) {
  sessionRoot.next = tempDir("continue-session-");
  return spec(runId);
}

// The effective system ends with the workspace section, as the real agent's does.
const system = (input: AgentInput) =>
  `system prompt${buildSessionWorkspaceSection(input.session, input.agentCwd, input.activeTools)}`;

let firstSystem: string | undefined;
const answered = async (input: AgentInput) => {
  firstSystem = system(input);
  await input.contextRecorder.checkpoint({
    messages: [
      { role: "user", content: "run" },
      { role: "assistant", content: "The homepage returned 200." },
    ],
    system: system(input),
  });
  return RUN_RESULT;
};

/** What a continued run reads first: the waiting message, drained before any model call. */
let firstInput: string[] = [];
let resumedWith: string | undefined;
const followsUp = async (input: AgentInput) => {
  resumedWith = input.systemPrompt;
  expect(input.messages?.at(-1)).toMatchObject({ role: "assistant" });
  const inbound = await input.inbox.drain({ wait: false, mode: "all" });
  firstInput = inbound.map((m) => m.text);
  input.inbox.delivered?.(inbound.map((m) => m.id));
  await input.contextRecorder.checkpoint({
    messages: [
      ...(input.messages ?? []),
      ...inbound.map((m) => ({ role: "user", content: m.text })),
      { role: "assistant", content: "The login form also returned 200." },
    ],
    system: system(input),
  });
  return RUN_RESULT;
};

beforeEach(async () => {
  dirs = [];
  firstInput = [];
  resumedWith = undefined;
  runAgent.mockReset();
  sessions.clear();
  store = await openSqliteRunStore(join(tempDir("continue-db-"), "runs.db"));
});

afterEach(() => {
  store.close();
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

describe("a message to a finished recorded run", () => {
  it("a completed run accepts the message and resumes once, reading it first", async () => {
    const parsed = await admit("run_continue_done");
    runAgent.mockImplementationOnce(answered);
    const first = await runRecordedAgent({ spec: parsed, store });
    expect(first.record.status).toBe("completed");

    await expect(
      resumeRecordedAgent({ runId: parsed.runId, store }),
    ).rejects.toThrow("Run status completed cannot be recovered");

    await store.sendMessage(parsed.runId, {
      text: "Check the login form too.",
      delivery: "queue",
    });
    runAgent.mockImplementationOnce(followsUp);
    const resumed = await resumeRecordedAgent({ runId: parsed.runId, store });
    expect(resumed).toMatchObject({
      started: true,
      record: { status: "completed" },
    });
    expect(resumed.record.attemptId).not.toBe(first.record.attemptId);
    expect(firstInput).toEqual(["Check the login form too."]);
    // The system prompt the first run saved, as is: nothing probed or added again.
    expect(resumedWith).toBe(firstSystem);
    // A resume for a message adds no recovery note to the saved history.
    expect(planRunRecovery).toHaveBeenLastCalledWith(
      expect.objectContaining({ continuation: true }),
    );
    expect((await store.listMessages(parsed.runId))[0]?.deliveredAt).toEqual(
      expect.any(String),
    );
    expect((await store.listRecoveries(parsed.runId)).at(-1)?.input).toEqual(
      expect.objectContaining({ continuation: true }),
    );

    // Nothing is waiting any more, so it does not run again.
    const again = resumeRecordedAgent({ runId: parsed.runId, store });
    await expect(again).rejects.toBeInstanceOf(RunRecoveryBlockedError);
    await expect(again).rejects.toThrow(
      "Run status completed cannot be recovered",
    );
    expect(runAgent).toHaveBeenCalledTimes(2);
  });

  it("does not leave a polling interval when the post-claim journal read fails", async () => {
    const parsed = await admit("run_continue_bad_journal");
    runAgent.mockImplementationOnce(answered);
    await runRecordedAgent({ spec: parsed, store });
    await store.sendMessage(parsed.runId, {
      text: "Continue verification",
      delivery: "queue",
    });
    let claimed = false;
    const failingStore: Store = {
      ...store,
      claimRecovery: async (...args) => {
        const result = await store.claimRecovery(...args);
        claimed = true;
        return result;
      },
      listToolOperations: async (...args) => {
        if (claimed) throw new Error("journal unavailable after claim");
        return store.listToolOperations(...args);
      },
    };
    const start = vi.spyOn(globalThis, "setInterval");
    const stop = vi.spyOn(globalThis, "clearInterval");
    try {
      await expect(
        resumeRecordedAgent({ runId: parsed.runId, store: failingStore }),
      ).rejects.toThrow("journal unavailable after claim");
      for (const result of start.mock.results) {
        if (result.type === "return")
          expect(stop).toHaveBeenCalledWith(result.value);
      }
    } finally {
      start.mockRestore();
      stop.mockRestore();
    }
    expect(runAgent).toHaveBeenCalledTimes(1);
  });

  it("does not resume when its only message is removed while the resume is being checked", async () => {
    const parsed = await admit("run_continue_removed");
    runAgent.mockImplementationOnce(answered);
    await runRecordedAgent({ spec: parsed, store });
    const { id } = await store.sendMessage(parsed.runId, {
      text: "Check the login form too.",
      delivery: "queue",
    });
    const removedMidResume: Store = {
      ...store,
      claimRecovery: async (runId, claim) => {
        await store.cancelMessage(runId, id);
        return store.claimRecovery(runId, claim);
      },
    };

    await expect(
      resumeRecordedAgent({ runId: parsed.runId, store: removedMidResume }),
    ).rejects.toThrow("The message that would continue this run was removed");
    expect(runAgent).toHaveBeenCalledTimes(1);
    expect((await store.get(parsed.runId))?.status).toBe("completed");
  });

  it("a run the operator stopped continues too, with the stop cleared for its new execution", async () => {
    const parsed = await admit("run_continue_stopped");
    runAgent.mockImplementationOnce(async (input: AgentInput) => {
      await answered(input);
      await new Promise((_, reject) =>
        input.abortSignal.addEventListener("abort", () =>
          reject(Object.assign(new Error("aborted"), { name: "AbortError" })),
        ),
      );
    });
    const running = runRecordedAgent({ spec: parsed, store });
    await vi.waitFor(async () =>
      expect((await store.get(parsed.runId))?.status).toBe("running"),
    );
    await vi.waitFor(async () =>
      expect(await store.getContext(parsed.runId)).toBeDefined(),
    );
    const control = await store.getControl(parsed.runId);
    await store.requestControl(parsed.runId, "stop", control?.revision ?? 0);
    await running.catch(() => {});
    expect((await store.get(parsed.runId))?.status).toBe("cancelled");

    await store.sendMessage(parsed.runId, {
      text: "Finish the summary.",
      delivery: "queue",
    });
    runAgent.mockImplementationOnce(followsUp);
    const resumed = await resumeRecordedAgent({ runId: parsed.runId, store });
    expect(resumed.record.status).toBe("completed");
    expect(firstInput).toEqual(["Finish the summary."]);
    expect((await store.getControl(parsed.runId))?.intent).toBe("run");
  });
});
