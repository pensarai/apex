import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type ModelMessage, type ToolExecutionOptions, tool } from "ai";
import { afterEach, describe, expect, it } from "vitest";
import { z } from "zod";
import { fitMessagesToContext } from "../ai/contextManagement";
import { AgentEventBus } from "../eventBus";
import type { ToolExecutionRecorder } from "../runtime/runToolStore";
import { loadSessionEvents } from "../session/persistence";
import { createEventToolRecorder } from "./eventToolRecorder";
import { AgentMessageWriter } from "./messagePersistence";
import { createPlanProjection, planUpdateInputSchema } from "./plan";
import type { RecordedEvent } from "./recordedEvents";
import { wrapRecordedTools } from "./recordedTools";

const directories: string[] = [];
afterEach(() => {
  for (const dir of directories.splice(0))
    rmSync(dir, { recursive: true, force: true });
});
const options = (toolCallId: string): ToolExecutionOptions => ({
  toolCallId,
  messages: [],
});
const plan = (step: string) => ({
  plan: [{ step, status: "pending" as const }],
});

function setup(recorderOverride?: ToolExecutionRecorder) {
  const directory = mkdtempSync(join(tmpdir(), "plan-replay-"));
  directories.push(directory);
  const eventsPath = join(directory, "events.jsonl");
  const bus = new AgentEventBus();
  const projection = createPlanProjection(bus, "session");
  const writer = new AgentMessageWriter({ messagesPath: null, eventsPath });
  const recorder =
    recorderOverride ?? createEventToolRecorder(writer, "session");
  const tools = wrapRecordedTools(
    {
      update_plan: tool({
        inputSchema: planUpdateInputSchema,
        execute: async (input, options) =>
          projection.prepare(input, options.toolCallId),
      }),
      list_tasks: tool({
        inputSchema: z.object({}).strict(),
        execute: async () => projection.read(),
      }),
      echo: tool({
        inputSchema: z.object({ text: z.string() }),
        execute: async ({ text }) => ({ text }),
      }),
    },
    recorder,
    (event) => projection.accept({ ...event, sessionId: "session" }),
  );
  const call = (name: string, input: unknown, id: string) =>
    (
      tools[name]!.execute as (
        input: unknown,
        options: ToolExecutionOptions,
      ) => Promise<unknown>
    )(input, options(id));
  return { bus, projection, tools, call, recorder, eventsPath, writer };
}

describe("recorded progress plans", () => {
  it("replaces, removes and clears the entire plan", async () => {
    const h = setup();
    await h.call("update_plan", plan("Inspect"), "first");
    await h.call("update_plan", plan("Verify"), "second");
    expect(await h.call("list_tasks", {}, "read")).toMatchObject({
      version: 1,
      revision: 2,
      ...plan("Verify"),
    });
    await h.call("update_plan", { plan: [] }, "clear");
    expect(h.projection.read()).toEqual({ version: 1, revision: 3, plan: [] });
  });

  it("validates perimeter without enforcing one-active-step guidance", () => {
    expect(
      planUpdateInputSchema.safeParse({
        plan: [{ step: "x", status: "failed" }],
      }).success,
    ).toBe(false);
    expect(
      planUpdateInputSchema.safeParse({ ...plan("x"), sessionId: "another" })
        .success,
    ).toBe(false);
    expect(
      planUpdateInputSchema.safeParse(plan("x".repeat(16 * 1024))).success,
    ).toBe(false);
    expect(
      planUpdateInputSchema.safeParse({
        plan: [1, 2].map(() => ({ step: "x", status: "in_progress" })),
      }).success,
    ).toBe(true);
  });

  it("records an unrelated tool through the same durable seam", async () => {
    const h = setup();
    expect(await h.call("echo", { text: "hello" }, "echo")).toEqual({
      text: "hello",
    });
    const events = readFileSync(h.eventsPath, "utf8")
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line));
    expect(events.map((event) => event.event)).toEqual([
      "tool-call-complete",
      "tool-result",
    ]);
    expect(events[1].payload.result).toEqual({ text: "hello" });
  });

  it("survives context replacement and a fresh projection with no task files", async () => {
    const h = setup();
    const accepted = await h.call(
      "update_plan",
      plan("Finish verification " + "with evidence ".repeat(700)),
      "write",
    );
    const history: ModelMessage[] = [
      { role: "user", content: "Finish the patch" },
      {
        role: "assistant",
        content: [
          {
            type: "tool-call",
            toolCallId: "write",
            toolName: "update_plan",
            input: plan("Finish verification"),
          },
        ],
      },
      {
        role: "tool",
        content: [
          {
            type: "tool-result",
            toolCallId: "write",
            toolName: "update_plan",
            output: {
              type: "text",
              value: JSON.stringify(accepted),
            },
          },
        ],
      },
      { role: "user", content: "Continue" },
    ];
    const compacted = fitMessagesToContext(history, {
      contextWindow: 15_000,
      maxOutputTokens: 1_000,
      overheadTokens: 0,
      sessionPath: h.eventsPath.replace("/events.jsonl", ""),
    });
    expect(compacted.modified).toBe(true);
    expect(await h.call("list_tasks", {}, "after-compaction")).toEqual(
      accepted,
    );
    const events = readFileSync(h.eventsPath, "utf8")
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as RecordedEvent);
    const resumed = createPlanProjection(
      new AgentEventBus(),
      "session",
      events,
    );
    expect(resumed.read()).toEqual(accepted);
    expect(resumed.prepare(plan("Next"), "next").revision).toBe(2);
  });

  it("deduplicates repeated results and ignores late earlier revisions and child sessions", async () => {
    const h = setup();
    const first = await h.call("update_plan", plan("First"), "one");
    const second = await h.call("update_plan", plan("Second"), "two");
    h.bus.emit("tool-result", {
      toolCallId: "one",
      toolName: "update_plan",
      result: first,
      sessionId: "session",
    });
    h.bus.emit("tool-result", {
      toolCallId: "child",
      toolName: "update_plan",
      result: { version: 1, revision: 99, ...plan("Child") },
      sessionId: "child",
    });
    h.bus.emit("tool-result", {
      toolCallId: "failed",
      toolName: "update_plan",
      result: { success: false },
      sessionId: "session",
    });
    expect(h.projection.read()).toEqual(second);
  });

  it("keeps call order when accepted results arrive in reverse order", () => {
    const h = setup();
    const first = h.projection.prepare(plan("First"), "first");
    const second = h.projection.prepare(plan("Second"), "second");
    h.projection.accept({
      toolCallId: "second",
      toolName: "update_plan",
      result: second,
    });
    h.projection.accept({
      toolCallId: "first",
      toolName: "update_plan",
      result: first,
    });
    expect(h.projection.read()).toEqual(second);
  });

  it("refuses an unfinished recorded write instead of forgetting it", () => {
    expect(() =>
      createPlanProjection(new AgentEventBus(), "session", [
        {
          event: "tool-call-complete",
          payload: {
            toolCallId: "missing",
            toolName: "update_plan",
            args: plan("Missing"),
            sessionId: "session",
          },
        },
      ]),
    ).toThrow("unknown outcome");
  });

  it("reuses an acknowledged call and rejects conflicting retry input", async () => {
    const h = setup();
    const accepted = await h.call("update_plan", plan("  Inspect  "), "same");
    expect(accepted).toMatchObject(plan("Inspect"));
    expect(await h.call("update_plan", plan("  Inspect  "), "same")).toEqual(
      accepted,
    );
    await expect(
      h.call("update_plan", plan("Different"), "same"),
    ).rejects.toThrow("Conflicting");
    expect(h.projection.read()).toEqual(accepted);
  });

  it("replays the committed model conversion despite a later raw observation", async () => {
    const h = setup();
    await h.recorder.beforeExecute({
      toolCallId: "converted",
      toolName: "echo",
      input: {},
    });
    await h.recorder.settle("converted", {
      type: "error-text",
      value: "Rejected",
    });
    const events = readFileSync(h.eventsPath, "utf8")
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as RecordedEvent);
    events.push({
      event: "tool-result",
      payload: {
        toolCallId: "converted",
        toolName: "echo",
        result: { raw: "different" },
        sessionId: "session",
      },
    });
    const resumed = createEventToolRecorder(
      new AgentMessageWriter({ messagesPath: null, eventsPath: h.eventsPath }),
      "session",
      events,
    );
    expect(
      await resumed.beforeExecute({
        toolCallId: "converted",
        toolName: "echo",
        input: {},
      }),
    ).toEqual({
      kind: "reuse",
      output: { type: "error-text", value: "Rejected" },
    });
  });

  it("refuses malformed accepted snapshots instead of fabricating an empty plan", () => {
    expect(() =>
      createPlanProjection(new AgentEventBus(), "session", [
        {
          event: "tool-result",
          payload: {
            toolCallId: "missing",
            toolName: "update_plan",
            result: { unavailable: true },
            sessionId: "session",
          },
        },
      ]),
    ).toThrow();
  });

  it("never exposes an uncommitted plan, and accepts the host canonical output", async () => {
    let fail = true;
    const recorder: ToolExecutionRecorder = {
      beforeExecute: async () => ({ kind: "execute" }),
      settle: async (_id, output) => {
        if (fail) throw new Error("commit failed");
        return {
          type: "json",
          value: { version: 1, revision: 2, ...plan("[redacted]") },
        };
      },
      unknown: async () => {},
      flush: async () => {},
    };
    const h = setup(recorder);
    await expect(
      h.call("update_plan", plan("secret"), "failed"),
    ).rejects.toThrow("commit failed");
    expect(h.projection.read().plan).toEqual([]);
    fail = false;
    const accepted = await h.call("update_plan", plan("secret"), "accepted");
    expect(accepted).toEqual(h.projection.read());
    expect(h.projection.read().plan[0]?.step).toBe("[redacted]");
  });

  it("detects loss of the entire event log independently of compacted messages", async () => {
    const h = setup();
    await h.call("update_plan", plan("Keep this exact"), "write");
    const rootPath = h.eventsPath.replace("/events.jsonl", "");
    expect(loadSessionEvents(rootPath).length).toBeGreaterThan(0);
    rmSync(h.eventsPath);
    expect(() => loadSessionEvents(rootPath)).toThrow("missing or truncated");
    writeFileSync(h.eventsPath, "");
    expect(() => loadSessionEvents(rootPath)).toThrow("missing or truncated");
  });

  it("refuses to acknowledge when the durable event path cannot be written", async () => {
    const writer = new AgentMessageWriter({
      messagesPath: null,
      eventsPath: "/dev/null/missing/events.jsonl",
    });
    const recorder = createEventToolRecorder(writer, "session");
    await expect(
      recorder.beforeExecute({
        toolCallId: "write",
        toolName: "echo",
        input: {},
      }),
    ).rejects.toThrow();
    await expect(recorder.flush()).rejects.toThrow();
  });
  it.each([
    "delete",
    "truncate",
  ] as const)("cannot conceal a %s of acknowledged history with later writes", async (damage) => {
    const h = setup();
    await h.call("update_plan", plan("Keep this exact"), "accepted");
    const marker = readFileSync(`${h.eventsPath}.committed`, "utf8");
    if (damage === "delete") rmSync(h.eventsPath);
    else writeFileSync(h.eventsPath, "");
    h.writer.appendEvent({
      event: "tool-result",
      payload: {
        toolName: "echo",
        toolCallId: "observation",
        result: { text: "later" },
      },
    });
    await h.writer.waitForPendingWrites();
    expect(h.writer.eventsLost).toBe(true);
    await expect(h.call("echo", { text: "later" }, "later")).rejects.toThrow(
      "incomplete",
    );
    expect(readFileSync(`${h.eventsPath}.committed`, "utf8")).toBe(marker);
    expect(() => loadSessionEvents(join(h.eventsPath, ".."))).toThrow(
      "missing or truncated",
    );
  });

  it("refuses a durable write directly after acknowledged history is lost", async () => {
    const h = setup();
    await h.call("echo", { text: "acknowledged" }, "accepted");
    const marker = readFileSync(`${h.eventsPath}.committed`, "utf8");
    rmSync(h.eventsPath);
    await expect(h.call("echo", { text: "later" }, "later")).rejects.toThrow(
      "missing or truncated",
    );
    expect(readFileSync(`${h.eventsPath}.committed`, "utf8")).toBe(marker);
  });

  it("does not replay or later publish a receipt whose commit marker failed", async () => {
    const h = setup();
    await h.call("update_plan", plan("Préserver 日本語"), "accepted");
    const previous = h.projection.read();
    await h.recorder.beforeExecute({
      toolName: "update_plan",
      toolCallId: "failed",
      input: plan("Invisible"),
    });
    const marker = readFileSync(`${h.eventsPath}.committed`, "utf8");
    mkdirSync(`${h.eventsPath}.committed.tmp`);
    await expect(
      h.recorder.settle("failed", {
        type: "json",
        value: { version: 1, revision: 2, ...plan("Invisible") },
      }),
    ).rejects.toThrow();
    expect(h.projection.read()).toEqual(previous);
    const records = loadSessionEvents(join(h.eventsPath, ".."));
    expect(
      records
        .filter((record) => record.event === "tool-result")
        .map((record) => record.payload.result),
    ).toEqual([previous]);
    expect(() =>
      createPlanProjection(new AgentEventBus(), "session", records),
    ).toThrow("unknown outcome");
    const resumed = createEventToolRecorder(
      new AgentMessageWriter({ messagesPath: null, eventsPath: h.eventsPath }),
      "session",
      records,
    );
    await expect(
      resumed.beforeExecute({
        toolName: "update_plan",
        toolCallId: "failed",
        input: plan("Invisible"),
      }),
    ).rejects.toThrow("unknown");
    await expect(
      resumed.beforeExecute({
        toolName: "echo",
        toolCallId: "unrelated",
        input: {},
      }),
    ).rejects.toThrow("unpublished receipt");
    expect(readFileSync(`${h.eventsPath}.committed`, "utf8")).toBe(marker);
  });
});
