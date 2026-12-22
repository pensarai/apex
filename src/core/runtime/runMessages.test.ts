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
let attemptId: string;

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
  attemptId = record.attemptId;
  await store.transition(RUN_ID, attemptId, "running");
});

afterEach(() => {
  store.close();
  rmSync(dir, { recursive: true, force: true });
});

const makeInbox = (hasLiveChildren = () => false) =>
  createRunInbox({
    runId: RUN_ID,
    attemptId,
    store,
    hasLiveChildren,
    pollIntervalMs: 5,
  });

describe("run messages", () => {
  it("delivers the report of a child that finishes between the queue read and the liveness check", async () => {
    let live = true;
    const inbox = makeInbox(() => {
      if (live) {
        live = false;
        inbox.push?.({
          id: "child-done",
          origin: "system",
          text: "worker finished",
          createdAt: new Date().toISOString(),
        });
      }
      return live;
    });
    expect((await inbox.drain({ wait: true })).map((m) => m.id)).toEqual([
      "child-done",
    ]);
  });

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

  it("delivers a message with the context commit that saves it, and hands it over again to the next attempt if that commit never happened", async () => {
    const lost = await store.sendMessage(RUN_ID, {
      text: "correction",
      delivery: "steer",
    });
    const inbox = makeInbox();
    expect((await inbox.drain({ wait: false })).map((m) => m.id)).toEqual([
      lost.id,
    ]);
    inbox.delivered?.([lost.id]);
    expect((await store.listMessages(RUN_ID))[0]?.deliveredAt).toBeUndefined();

    const resumed = createRunInbox({
      runId: RUN_ID,
      attemptId: "exec_00000000-0000-4000-8000-000000000001",
      store,
      hasLiveChildren: () => false,
    });
    expect((await resumed.drain({ wait: false })).map((m) => m.id)).toEqual([
      lost.id,
    ]);

    const kept = await store.sendMessage(RUN_ID, {
      text: "saved",
      delivery: "steer",
    });
    await inbox.drain({ wait: false });
    inbox.delivered?.([kept.id]);
    await store.commitContext(
      RUN_ID,
      attemptId,
      0,
      { kind: "replace", messages: [], system: null },
      undefined,
      inbox.takeDelivered(),
    );
    const saved = (await store.listMessages(RUN_ID)).find(
      (m) => m.id === kept.id,
    );
    expect(saved?.deliveredAt).toBeDefined();
  });

  it("frees a message claimed by an attempt that failed before saving it", async () => {
    const note = await store.sendMessage(RUN_ID, {
      text: "note",
      delivery: "steer",
    });
    await makeInbox().drain({ wait: false });
    await expect(store.cancelMessage(RUN_ID, note.id)).rejects.toThrow(
      "already delivered",
    );
    await store.transition(RUN_ID, attemptId, "failed");
    await store.cancelMessage(RUN_ID, note.id);
    expect(await store.listMessages(RUN_ID)).toEqual([]);
  });

  it("an idle wait on a live child returns when a queued message arrives", async () => {
    let live = true;
    const inbox = makeInbox(() => live);
    const waiting = inbox.drain({ wait: true });
    await store.sendMessage(RUN_ID, { text: "hello", delivery: "queue" });
    expect((await waiting).map((m) => m.text)).toEqual(["hello"]);
    live = false;
  });

  it("rejects messages for an unknown or finished run", async () => {
    await expect(
      store.sendMessage("nope", { text: "x", delivery: "queue" }),
    ).rejects.toThrow("Run does not exist");
  });
});
