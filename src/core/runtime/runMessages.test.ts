import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { createRunInbox } from "./runInbox";
import { openSqliteRunStore } from "./sqliteRunStore";

type Store = Awaited<ReturnType<typeof openSqliteRunStore>>;

const RUN_ID = "run_messages_test_01";
let dir: string;
let store: Store;

beforeEach(async () => {
  dir = mkdtempSync(join(tmpdir(), "run-messages-"));
  store = await openSqliteRunStore(join(dir, "runs.sqlite"));
  const { record } = await store.admit({
    schemaVersion: 1,
    configVersion: 1,
    runId: RUN_ID,
    prompt: "Request the target homepage once and summarize the response.",
    target: "http://127.0.0.1:8080",
    model: "claude-sonnet-5-5",
    activeTools: ["http_request"],
    environment: { kind: "local", cwd: dir },
    scope: {
      version: 1,
      allowedHosts: ["127.0.0.1"],
      allowedPorts: [8080],
      strictScope: true,
      allowDestructiveActions: false,
      allowRateLimitTesting: false,
    },
    credentialRefs: [],
  });
  await store.transition(RUN_ID, record.attemptId, "running");
});

afterEach(() => {
  store.close();
  rmSync(dir, { recursive: true, force: true });
});

const makeInbox = (hasLiveChildren = () => false) =>
  createRunInbox({
    runId: RUN_ID,
    store,
    hasLiveChildren,
    pollIntervalMs: 5,
  });

describe("run messages", () => {
  it("holds a queued message until the turn ends, and delivers it once", async () => {
    const queued = await store.sendMessage(RUN_ID, {
      text: "later",
      delivery: "queue",
    });
    const steered = await store.sendMessage(RUN_ID, {
      text: "now",
      delivery: "steer",
    });
    const inbox = makeInbox();

    expect((await inbox.drain({ wait: false })).map((m) => m.id)).toEqual([
      steered.id,
    ]);
    expect((await inbox.drain({ wait: false })).length).toBe(0);
    const [atEnd] = await inbox.drain({ wait: true });
    expect(atEnd).toMatchObject({ id: queued.id, origin: "user" });
    expect((await inbox.drain({ wait: true })).length).toBe(0);
  });

  it("send now makes a queued message readable mid-turn and stamps the interrupt", async () => {
    const queued = await store.sendMessage(RUN_ID, {
      text: "act sooner",
      delivery: "queue",
    });
    const promoted = await store.promoteMessage(RUN_ID, queued.id);
    expect(promoted).toMatchObject({ delivery: "steer" });
    expect(promoted.interruptRequestedAt).toBeDefined();
    expect((await makeInbox().drain({ wait: false })).map((m) => m.id)).toEqual(
      [queued.id],
    );
  });

  it("edits and cancels only undelivered messages", async () => {
    const a = await store.sendMessage(RUN_ID, { text: "a", delivery: "queue" });
    const b = await store.sendMessage(RUN_ID, { text: "b", delivery: "queue" });
    await store.editMessage(RUN_ID, a.id, "a2");
    await store.cancelMessage(RUN_ID, b.id);
    expect((await store.listMessages(RUN_ID)).map((m) => m.text)).toEqual([
      "a2",
    ]);
    await makeInbox().drain({ wait: true });
    for (const act of [
      () => store.editMessage(RUN_ID, a.id, "late"),
      () => store.cancelMessage(RUN_ID, a.id),
      () => store.promoteMessage(RUN_ID, a.id),
    ])
      await expect(act()).rejects.toThrow("already delivered");
  });

  it("an idle wait on a live child returns when a queued message arrives", async () => {
    let live = true;
    const inbox = makeInbox(() => live);
    const waiting = inbox.drain({ wait: true });
    await store.sendMessage(RUN_ID, { text: "hello", delivery: "queue" });
    expect((await waiting).map((m) => m.text)).toEqual(["hello"]);
    live = false;
  });

  it("rejects messages and stops for an unknown or finished run", async () => {
    await expect(
      store.sendMessage("nope", { text: "x", delivery: "queue" }),
    ).rejects.toThrow("Run does not exist");
    await expect(store.requestSubagentStop("nope", "c1")).rejects.toThrow(
      "Run does not exist",
    );
  });

  it("hands each subagent stop over once", async () => {
    await store.requestSubagentStop(RUN_ID, "child-1");
    await store.requestSubagentStop(RUN_ID, "child-1");
    await store.requestSubagentStop(RUN_ID, "child-2");
    expect(await store.takeSubagentStops(RUN_ID)).toEqual([
      "child-1",
      "child-2",
    ]);
    expect(await store.takeSubagentStops(RUN_ID)).toEqual([]);
  });
});
