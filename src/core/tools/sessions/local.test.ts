import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeEach, describe, expect, it } from "vitest";
import { InProcessInbox, registerInbox } from "../../harness/inProcessInbox";
import { createLocalSessionBackend } from "./local";

const SPILL = "11111111-1111-4111-8111-111111111111";

const call = (id: string, toolName: string, input: unknown) => ({
  type: "tool-call",
  toolCallId: id,
  toolName,
  input,
});
const result = (id: string, toolName: string, value: unknown) => ({
  type: "tool-result",
  toolCallId: id,
  toolName,
  output: { type: "json", value },
});

let rootPath: string;
let live: { childId: string; parentId?: string; blocking?: boolean }[];

function write(path: string, value: unknown) {
  mkdirSync(join(path, ".."), { recursive: true });
  writeFileSync(path, JSON.stringify(value));
}

function backend(subagentId?: string) {
  return createLocalSessionBackend({
    session: { id: "ses_root", rootPath } as never,
    subagentId,
    subagentSpawner: {
      liveChildren: (parentId?: string) =>
        live.filter((c) => !parentId || c.parentId === parentId) as never,
    },
  });
}

beforeEach(() => {
  rootPath = mkdtempSync(join(tmpdir(), "apex-sessions-"));
  live = [];
  write(join(rootPath, "messages.json"), [
    { role: "user", content: "scan the target" },
    {
      role: "assistant",
      content: [
        { type: "text", text: "delegating" },
        call("c1", "spawn_agent", { task: "recon" }),
      ],
    },
    {
      role: "tool",
      content: [result("c1", "spawn_agent", { subagentId: "ses_child" })],
    },
  ]);
  write(join(rootPath, "subagents/ses_child/messages.json"), [
    {
      role: "assistant",
      content: [
        call("d1", "spawn_agent", { task: "deep" }),
        call("d0", "execute_command", { command: "curl x" }),
      ],
    },
    {
      role: "tool",
      content: [
        result("d1", "spawn_agent", { subagentId: "ses_grandchild" }),
        result("d0", "execute_command", `big output tool-output:${SPILL}`),
      ],
    },
  ]);
  write(join(rootPath, "subagents/ses_grandchild/messages.json"), [
    { role: "assistant", content: [{ type: "text", text: "grandchild done" }] },
  ]);
  mkdirSync(join(rootPath, "subagents/ses_child/logs/tool-output"), {
    recursive: true,
  });
  writeFileSync(
    join(rootPath, `subagents/ses_child/logs/tool-output/${SPILL}.txt`),
    `${"x".repeat(500)}NEEDLE-in-spill`,
  );
});

describe("local session backend", () => {
  it("lists the run's children with live status", async () => {
    live = [{ childId: "ses_child" }];
    const page = await backend().list({ parentId: "current" }, { limit: 20 });
    expect(
      page.items.map((s) => [s.id, s.status, s.live, s.childCount]),
    ).toEqual([["ses_child", "running", true, 1]]);
    expect(page.coverage.complete).toBe(true);
  });

  it("reads newest first and pages back with `before`", async () => {
    const first = await backend().read({ sessionId: "current" }, { limit: 2 });
    expect(first.entries.map((e) => e.type)).toEqual(["subagent_ref", "text"]);
    expect(first.entries[0].childSessionId).toBe("ses_child");
    expect(first.older).toBe(1);
    const second = await backend().read(
      { sessionId: "current" },
      { limit: 2, before: first.older },
    );
    expect(second.entries.map((e) => e.text)).toEqual(["scan the target"]);
    expect(second.older).toBeUndefined();
  });

  it("stops a page at 12,000 characters and pages back from the first unread entry", async () => {
    write(join(rootPath, "subagents/ses_grandchild/messages.json"), [
      {
        role: "assistant",
        content: ["a", "b", "c", "d"].map((c) => ({
          type: "text",
          text: c.repeat(5_000),
        })),
      },
    ]);
    const first = await backend().read(
      { sessionId: "ses_grandchild" },
      { limit: 20 },
    );
    expect(first.entries.map((e) => e.text[0])).toEqual(["d", "c"]);
    expect(first.older).toBe(2);
    expect(first.coverage).toMatchObject({
      stoppedEarly: "char-budget",
      complete: false,
    });
    const second = await backend().read(
      { sessionId: "ses_grandchild" },
      { limit: 20, before: first.older },
    );
    expect(second.entries.map((e) => e.text[0])).toEqual(["b", "a"]);
    expect(second.older).toBeUndefined();
  });

  it("keeps a full read of a large spill within the page budget", async () => {
    writeFileSync(
      join(rootPath, `subagents/ses_child/logs/tool-output/${SPILL}.txt`),
      "y".repeat(50_000),
    );
    const page = await backend().read(
      { sessionId: "ses_child" },
      { limit: 5, types: ["tool"], full: true },
    );
    expect(page.entries).toHaveLength(1);
    expect(page.entries[0].text.length).toBeLessThanOrEqual(12_001);
    expect(page.entries[0].clipped?.totalChars).toBeGreaterThan(50_000);
  });

  it("flags a spilled tool output as preview-only unless read in full", async () => {
    const brief = await backend().read(
      { sessionId: "ses_child" },
      { limit: 5, types: ["tool"] },
    );
    expect(brief.entries[0].previewOnly).toBe(true);
    expect(brief.coverage.previewOnly.addresses).toEqual([
      brief.entries[0].address,
    ]);
    const full = await backend().read(
      { sessionId: "ses_child" },
      { limit: 5, types: ["tool"], full: true },
    );
    expect(full.entries[0].text).toContain("NEEDLE-in-spill");
  });

  it("finds a hit inside a child's spilled tool output with its address", async () => {
    const found = await backend().search(
      { tree: "current" },
      "needle-in-spill",
    );
    expect(found.hits.map((h) => [h.address, h.sessionId])).toEqual([
      ["ses_child/m0/p1", "ses_child"],
    ]);
    expect(found.sessions.ses_child.id).toBe("ses_child");
    expect(found.coverage).toMatchObject({
      sessionsInScope: 3,
      complete: true,
    });
  });

  it("reports a spill that is gone as unreadable, not as complete", async () => {
    const found = await backend().search({ session: "ses_child" }, "nothing");
    expect(found.coverage.complete).toBe(true);
    writeFileSync(
      join(rootPath, "subagents/ses_child/messages.json"),
      JSON.stringify([
        {
          role: "assistant",
          content: [call("d0", "execute_command", {})],
        },
        {
          role: "tool",
          content: [
            result(
              "d0",
              "execute_command",
              `tool-output:${"2".repeat(8)}-2222-4222-8222-222222222222`,
            ),
          ],
        },
      ]),
    );
    const gone = await backend().search({ session: "ses_child" }, "nothing");
    expect(gone.coverage.unreadable.count).toBe(1);
    expect(gone.coverage.complete).toBe(false);
  });

  it("never reveals a session outside the caller's subtree", async () => {
    const child = backend("ses_child");
    await expect(
      child.read({ sessionId: "ses_root" }, { limit: 5 }),
    ).rejects.toThrow(/not found/);
    await expect(
      child.list({ parentId: "ses_root" }, { limit: 5 }),
    ).rejects.toThrow(/not found/);
    await expect(child.search({ tree: "ses_root" }, "scan")).rejects.toThrow(
      /not found/,
    );
    const own = await child.search({ tree: "current" }, "grandchild done");
    expect(own.hits.map((h) => h.sessionId)).toEqual(["ses_grandchild"]);
    const nested = await child.read(
      { sessionId: "ses_grandchild" },
      { limit: 5 },
    );
    expect(nested.lineage.map((s) => s.id)).toEqual(["ses_child"]);
  });

  it("continues a capped search from coverage.next", async () => {
    write(join(rootPath, "subagents/ses_child/messages.json"), [
      {
        role: "assistant",
        content: Array.from({ length: 30 }, (_, i) => ({
          type: "text",
          text: `hit ${i}`,
        })),
      },
    ]);
    const first = await backend().search({ session: "ses_child" }, "hit");
    expect(first.hits).toHaveLength(20);
    expect(first.coverage.complete).toBe(false);
    const rest = await backend().search(
      { session: "ses_child" },
      "hit",
      first.coverage.next,
    );
    expect(rest.hits).toHaveLength(10);
    expect(rest.coverage.complete).toBe(true);
  });

  it("delivers send to a live direct child's inbox, refuses a finished one and finds no other", async () => {
    live = [
      { childId: "ses_child", parentId: "ses_root" },
      { childId: "ses_grandchild", parentId: "ses_child" },
    ];
    const inbox = new InProcessInbox(() => true);
    const unregister = registerInbox("ses_child", inbox);
    registerInbox("ses_grandchild", new InProcessInbox(() => true));
    try {
      const sent = await backend().send({ sessionId: "ses_child" }, "hi");
      expect(sent).toEqual({ messageId: expect.any(String) });
      expect(await inbox.drain({ wait: false })).toMatchObject([
        {
          text: "hi",
          origin: "agent",
          from: { sessionId: "ses_root", relation: "parent" },
        },
      ]);
      await expect(
        backend().send({ sessionId: "ses_grandchild" }, "hi"),
      ).rejects.toThrow(/not found/);
      live = [];
      expect(await backend().send({ sessionId: "ses_child" }, "hi")).toEqual({
        refused: "Session ses_child is not running.",
      });
      await expect(
        backend().send({ sessionId: "ses_nobody" }, "hi"),
      ).rejects.toThrow(/not found/);
    } finally {
      unregister();
    }
  });

  it("delivers a child's message to its parent, frames a question, and finds no sibling", async () => {
    live = [
      { childId: "ses_child", parentId: "ses_root" },
      { childId: "ses_sibling", parentId: "ses_root" },
    ];
    const rootBox = new InProcessInbox(() => true);
    const childBox = new InProcessInbox(() => false);
    const un = [
      registerInbox("ses_root", rootBox),
      registerInbox("ses_child", childBox),
      registerInbox("ses_sibling", new InProcessInbox(() => false)),
    ];
    try {
      const child = backend("ses_child");
      await child.send({ sessionId: "ses_root" }, "found a login", "message");
      expect(await rootBox.drain({ wait: false })).toMatchObject([
        {
          origin: "agent",
          text: "found a login",
          from: { sessionId: "ses_child", relation: "child" },
        },
      ]);
      await expect(
        child.send({ sessionId: "ses_sibling" }, "hi"),
      ).rejects.toThrow(/not found/);

      await child.send({ sessionId: "ses_root" }, "which host?", "question");
      expect(await rootBox.drain({ wait: false })).toMatchObject([
        { kind: "question", from: { relation: "child" } },
      ]);
      const waiting = childBox.drain({ wait: true });
      await backend().send({ sessionId: "ses_child" }, "staging");
      expect(await waiting).toMatchObject([
        { text: "staging", from: { sessionId: "ses_root" } },
      ]);
    } finally {
      for (const u of un) u();
    }
  });

  it('resolves "parent" to the caller\'s direct parent and refuses it for a root agent', async () => {
    live = [{ childId: "ses_child", parentId: "ses_root" }];
    const rootBox = new InProcessInbox(() => true);
    const un = [
      registerInbox("ses_root", rootBox),
      registerInbox("ses_child", new InProcessInbox(() => false)),
    ];
    try {
      await backend("ses_child").send({ sessionId: "parent" }, "hello");
      expect(await rootBox.drain({ wait: false })).toMatchObject([
        { text: "hello", from: { sessionId: "ses_child", relation: "child" } },
      ]);
      expect(await backend().send({ sessionId: "parent" }, "hi")).toEqual({
        refused: expect.stringContaining("no parent"),
      });
      await expect(
        backend().send({ sessionId: "ses_nobody" }, "hi"),
      ).rejects.toThrow(/"parent"/);
    } finally {
      for (const u of un) u();
    }
  });

  it("refuses a question from a blocking child at once, since its parent is waiting on its result", async () => {
    live = [{ childId: "ses_child", parentId: "ses_root", blocking: true }];
    const rootBox = new InProcessInbox(() => false);
    const un = [
      registerInbox("ses_root", rootBox),
      registerInbox("ses_child", new InProcessInbox(() => false)),
    ];
    try {
      const child = backend("ses_child");
      expect(
        await child.send({ sessionId: "ses_root" }, "which host?", "question"),
      ).toEqual({ refused: expect.stringContaining("final answer") });
      await child.send({ sessionId: "ses_root" }, "found a login");
      expect(await rootBox.drain({ wait: false })).toMatchObject([
        { text: "found a login", from: { relation: "child" } },
      ]);
    } finally {
      for (const u of un) u();
    }
  });
});
