import {
  linkSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeEach, describe, expect, it } from "vitest";
import { InProcessInbox, registerInbox } from "../../harness/inProcessInbox";
import { toolOutputForModel } from "../toolOutput";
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
let started: {
  childId: string;
  parentId: string;
  startedAt: string;
  ended?: { outcome: string; stoppedBy?: string };
}[];
let continued: unknown[][];
let continueResult: unknown;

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
      startedChildren: (root: string) =>
        (root === "ses_root" ? started : []) as never,
    },
  });
}

const callerRun = new AbortController();

function continuingBackend() {
  return createLocalSessionBackend({
    session: { id: "ses_root", rootPath } as never,
    subagentConcurrency: 2,
    abortSignal: callerRun.signal,
    subagentSpawner: {
      liveChildren: () => [],
      startedChildren: () => started as never,
      continue: async (...args) => {
        continued.push(args);
        return continueResult as never;
      },
    },
  });
}

beforeEach(() => {
  rootPath = mkdtempSync(join(tmpdir(), "apex-sessions-"));
  live = [];
  started = [];
  continued = [];
  continueResult = undefined;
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
        {
          type: "tool-result",
          toolCallId: "d0",
          toolName: "execute_command",
          output: {
            type: "text",
            value: `tool-output:${SPILL}\nCaptured result saved.\nbig output`,
          },
        },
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

  it("reports the calling root as running while it runs, and a finished child as not", async () => {
    const root = await backend().read({ sessionId: "current" }, { limit: 1 });
    expect(root.session).toMatchObject({
      id: "ses_root",
      status: "running",
      live: true,
      endedAt: null,
    });
    const child = await backend().read(
      { sessionId: "ses_child" },
      { limit: 1 },
    );
    expect(child.lineage.map((s) => [s.id, s.status, s.live])).toEqual([
      ["ses_root", "running", true],
    ]);
    expect(child.session).toMatchObject({ status: "completed", live: false });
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
    expect(first.coverage.complete).toBe(false);
    expect(second.coverage.complete).toBe(true);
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

  it("reads a spill in full as its saved body, not the preview the model saw", async () => {
    const lines = Array.from({ length: 6_000 }, (_, i) => `line ${i}`);
    lines[3_000] = "MIDDLE-ONLY-IN-SAVED-BODY";
    const output = await toolOutputForModel(
      { session: { rootPath }, subagentId: "ses_child" } as never,
      "d0",
      { success: true, error: "", stdout: lines.join("\n") },
    );
    expect(output.type).toBe("text");
    expect(String(output.value).length).toBeGreaterThan(12_000);
    expect(String(output.value)).not.toContain("MIDDLE-ONLY-IN-SAVED-BODY");
    write(join(rootPath, "subagents/ses_child/messages.json"), [
      { role: "assistant", content: [call("d0", "execute_command", {})] },
      {
        role: "tool",
        content: [
          {
            type: "tool-result",
            toolCallId: "d0",
            toolName: "execute_command",
            output,
          },
        ],
      },
    ]);
    const page = await backend().read(
      { sessionId: "ses_child" },
      { limit: 5, types: ["tool"], full: true },
    );
    expect(page.entries[0].text).toMatch(
      /^execute_command\(\{\}\) → success:\ntrue/,
    );
    expect(page.entries[0].clipped?.totalChars).toBeLessThan(
      lines.join("\n").length + 100,
    );
  });

  it("expands a result that context fitting bounded to its saved body", async () => {
    write(join(rootPath, "subagents/ses_child/messages.json"), [
      { role: "assistant", content: [call("b1", "http_request", {})] },
      {
        role: "tool",
        content: [
          {
            type: "tool-result",
            toolCallId: "b1",
            toolName: "http_request",
            output: {
              type: "text",
              value: `head\n\n[... output truncated: 90000 bytes in full. Full output saved as tool-output:${SPILL}. Read the omitted part with read_file ...]\n\ntail`,
            },
          },
        ],
      },
    ]);
    const page = await backend().read(
      { sessionId: "ses_child" },
      { limit: 5, types: ["tool"], full: true },
    );
    expect(page.entries[0].text).toContain("NEEDLE-in-spill");
  });

  it("expands only the result that saved a spill, not a later read of its reference", async () => {
    write(join(rootPath, "subagents/ses_child/messages.json"), [
      {
        role: "assistant",
        content: [call("r1", "read_file", { path: `tool-output:${SPILL}` })],
      },
      {
        role: "tool",
        content: [
          result("r1", "read_file", {
            success: true,
            content: "3001: the requested window",
            path: `tool-output:${SPILL}`,
          }),
        ],
      },
    ]);
    const page = await backend().read(
      { sessionId: "ses_child" },
      { limit: 5, types: ["tool"], full: true },
    );
    expect(page.entries[0].text).toContain("the requested window");
    expect(page.entries[0].text).not.toContain("NEEDLE-in-spill");
    expect(page.entries[0].previewOnly).toBeUndefined();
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
            {
              type: "tool-result",
              toolCallId: "d0",
              toolName: "execute_command",
              output: {
                type: "text",
                value: `tool-output:${"2".repeat(8)}-2222-4222-8222-222222222222\nCaptured result saved.`,
              },
            },
          ],
        },
      ]),
    );
    const gone = await backend().search({ session: "ses_child" }, "nothing");
    expect(gone.coverage.unreadable.count).toBe(1);
    expect(gone.coverage.complete).toBe(false);
  });

  it("reports a session whose saved history does not parse as unreadable, not as complete", async () => {
    writeFileSync(
      join(rootPath, "subagents/ses_child/messages.json"),
      '[{"role":"assistant","content":[',
    );
    const page = await backend().read({ sessionId: "ses_child" }, { limit: 5 });
    expect(page.entries).toEqual([]);
    expect(page.coverage.unreadable.addresses).toEqual(["ses_child"]);
    expect(page.coverage.complete).toBe(false);
    const found = await backend().search({ tree: "ses_root" }, "anything");
    expect(found.coverage.unreadable.addresses).toEqual(["ses_child"]);
    expect(found.coverage.complete).toBe(false);
  });

  it.each([
    ["a symbolic link", symlinkSync],
    ["a hard link", linkSync],
  ])("does not read a spill that is %s to a file outside the session", async (_, makeLink) => {
    const outside = join(rootPath, "..", `outside-${Date.now()}.txt`);
    writeFileSync(outside, "SECRET-outside-session");
    const spill = join(
      rootPath,
      `subagents/ses_child/logs/tool-output/${SPILL}.txt`,
    );
    rmSync(spill);
    makeLink(outside, spill);
    const page = await backend().read(
      { sessionId: "ses_child" },
      { limit: 5, full: true },
    );
    expect(JSON.stringify(page.entries)).not.toContain("SECRET");
    const found = await backend().search(
      { session: "ses_child" },
      "secret-outside",
    );
    expect(found.hits).toEqual([]);
    expect(found.coverage.unreadable.count).toBe(1);
    rmSync(outside);
  });

  it("does not read a spill whose directory links outside the session", async () => {
    const outsideDir = mkdtempSync(join(tmpdir(), "outside-"));
    writeFileSync(join(outsideDir, `${SPILL}.txt`), "SECRET-outside-session");
    const dir = join(rootPath, "subagents/ses_child/logs/tool-output");
    rmSync(dir, { recursive: true });
    symlinkSync(outsideDir, dir);
    const found = await backend().search(
      { session: "ses_child" },
      "secret-outside",
    );
    expect(found.hits).toEqual([]);
    expect(found.coverage.unreadable.count).toBe(1);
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
    const self = await child.read({ sessionId: "current" }, { limit: 5 });
    expect(self.lineage).toEqual([]);
  });

  it("lists a child the spawner started before it saved anything, as running", async () => {
    started = [
      {
        childId: "ses_new",
        parentId: "ses_child",
        startedAt: "2026-12-12T00:00:00.000Z",
      },
    ];
    live = [{ childId: "ses_new", parentId: "ses_child" }];
    const child = backend("ses_child");
    const kids = await child.list({ parentId: "current" }, { limit: 20 });
    expect(kids.items.map((s) => [s.id, s.status])).toContainEqual([
      "ses_new",
      "running",
    ]);
    const page = await child.read({ sessionId: "ses_new" }, { limit: 5 });
    expect(page.entries).toEqual([]);
    expect(page.session).toMatchObject({ live: true, parentId: "ses_child" });
  });

  it("keeps a child under the parent that started it after that parent's spawn result is compacted away", async () => {
    write(join(rootPath, "subagents/ses_child/messages.json"), [
      { role: "user", content: "summary of earlier work" },
    ]);
    const before = await backend("ses_child")
      .read({ sessionId: "ses_grandchild" }, { limit: 5 })
      .catch((e: Error) => e);
    expect(before).toBeInstanceOf(Error);
    started = [
      {
        childId: "ses_grandchild",
        parentId: "ses_child",
        startedAt: "2026-12-12T00:00:00.000Z",
      },
    ];
    const after = await backend("ses_child").read(
      { sessionId: "ses_grandchild" },
      { limit: 5 },
    );
    expect(after.session.parentId).toBe("ses_child");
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

  it("does not repeat matches when the session grows between pages", async () => {
    const hits = (n: number) => [
      {
        role: "assistant",
        content: Array.from({ length: n }, (_, i) => ({
          type: "text",
          text: `hit ${i}`,
        })),
      },
    ];
    write(join(rootPath, "subagents/ses_child/messages.json"), hits(30));
    const first = await backend().search({ session: "ses_child" }, "hit");
    write(join(rootPath, "subagents/ses_child/messages.json"), hits(31));
    const rest = await backend().search(
      { session: "ses_child" },
      "hit",
      first.coverage.next,
    );
    expect(rest.hits.map((h) => h.snippet)).toEqual(
      Array.from({ length: 10 }, (_, i) => `hit ${9 - i}`),
    );
  });

  it("refuses to resume a search over a history that compaction rewrote", async () => {
    const hits = (from: number, to: number) => [
      {
        role: "assistant",
        content: Array.from({ length: to - from }, (_, i) => ({
          type: "text",
          text: `hit ${from + i}`,
        })),
      },
    ];
    write(join(rootPath, "subagents/ses_child/messages.json"), hits(0, 40));
    const first = await backend().search({ session: "ses_child" }, "hit");
    write(join(rootPath, "subagents/ses_child/messages.json"), hits(32, 40));
    await expect(
      backend().search({ session: "ses_child" }, "hit", first.coverage.next),
    ).rejects.toThrow(/search again without a cursor/);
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
        refused:
          "Session ses_child is not running, and this host cannot continue it.",
      });
      await expect(
        backend().send({ sessionId: "ses_nobody" }, "hi"),
      ).rejects.toThrow(/not found/);
    } finally {
      unregister();
    }
  });

  it("continues a finished child through the spawner, with the message as its first input", async () => {
    continueResult = { continued: true, generation: 1 };
    const sent = await continuingBackend().send(
      { sessionId: "ses_child" },
      "Retest /admin.",
    );
    expect(sent).toEqual({
      messageId: expect.any(String),
      continued: true,
      generation: 1,
    });
    expect(continued).toEqual([
      [
        "ses_root",
        "ses_child",
        expect.objectContaining({
          id: (sent as { messageId: string }).messageId,
          text: "Retest /admin.",
          origin: "agent",
          from: { sessionId: "ses_root", relation: "parent" },
        }),
        { concurrency: 2, abortSignal: callerRun.signal },
      ],
    ]);

    continueResult = { refused: "Concurrent subagent limit reached (2)." };
    expect(
      await continuingBackend().send({ sessionId: "ses_child" }, "Again."),
    ).toEqual({ refused: "Concurrent subagent limit reached (2)." });
    expect(
      await continuingBackend().send(
        { sessionId: "ses_child" },
        "Which token?",
        "question",
      ),
    ).toEqual({ refused: expect.stringContaining("Only your parent answers") });
    await expect(
      continuingBackend().send({ sessionId: "ses_grandchild" }, "hi"),
    ).rejects.toThrow(/not found/);
    expect(continued).toHaveLength(2);
  });

  it("reports a child whose last run failed or was stopped as error, not completed", async () => {
    const status = async () =>
      (await backend().list({ parentId: "current" }, { limit: 10 })).items[0]
        ?.status;
    started = [
      {
        childId: "ses_child",
        parentId: "ses_root",
        startedAt: "2026-12-14T00:00:00Z",
        ended: { outcome: "completed" },
      },
    ];
    expect(await status()).toBe("completed");
    started[0].ended = { outcome: "failed" };
    expect(await status()).toBe("error");
    started[0].ended = { outcome: "stopped", stoppedBy: "user" };
    expect(await status()).toBe("error");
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

  it("refuses a question to a child, since only a parent waits for an answer", async () => {
    live = [{ childId: "ses_child", parentId: "ses_root" }];
    const childBox = new InProcessInbox(() => false);
    const unregister = registerInbox("ses_child", childBox);
    try {
      expect(
        await backend().send({ sessionId: "ses_child" }, "status?", "question"),
      ).toEqual({
        refused: expect.stringContaining("Only your parent answers a question"),
      });
      expect(await childBox.drain({ wait: false })).toEqual([]);
    } finally {
      unregister();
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
