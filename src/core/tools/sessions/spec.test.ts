import { asSchema } from "ai";
import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import type { SessionBackend, ToolBackends } from "../backends/types";
import { ALL_TOOL_NAMES, PLAN_MODE_TOOL_NAMES } from "../index";
import { sendMessage } from "../sendMessage";
import { spawnAgent } from "../spawnAgent";
import type { ToolContext } from "../types";
import { listSessions } from "./listSessions";
import { createLocalSessionBackend } from "./local";
import { readSession } from "./readSession";
import { searchSessions } from "./searchSessions";
import {
  listSessionsSpec,
  MAX_MESSAGE_CHARS,
  readSessionSpec,
  searchSessionsSpec,
  sendMessageSpec,
} from "./spec";

function context(sessions?: Partial<SessionBackend>): ToolContext {
  return {
    model: "test-model",
    session: { id: "ses_parent", rootPath: "/unused", targets: [] },
    backends: { sessions } as unknown as ToolBackends,
  } as unknown as ToolContext;
}

const call = { toolCallId: "call-1", messages: [] };

async function execute(
  tool: { execute?: (input: never, options: typeof call) => unknown },
  input: unknown,
) {
  if (!tool.execute) throw new Error("tool must have an executor");
  return tool.execute(input as never, call);
}

describe("session tool specs", () => {
  it("refuses a negative read cursor", () => {
    expect(
      readSessionSpec.input.safeParse({
        sessionId: "ses_child",
        before: -1,
        toolCallDescription: "x",
      }).success,
    ).toBe(false);
  });

  it("defaults to the calling session, named by the literal 'current'", () => {
    expect(
      listSessionsSpec.input.parse({ toolCallDescription: "x" }).parentId,
    ).toBe("current");
    expect(
      searchSessionsSpec.input.parse({ query: "500", toolCallDescription: "x" })
        .scope,
    ).toEqual({ tree: "current" });
    const shown = JSON.stringify(z.toJSONSchema(readSessionSpec.input));
    expect(shown).toContain('"const":"current"');
  });

  it("caps a message at 16 KiB", () => {
    const parse = (text: string) =>
      sendMessageSpec.input.safeParse({
        sessionId: "ses_child",
        text,
        toolCallDescription: "x",
      }).success;
    expect(parse("a".repeat(MAX_MESSAGE_CHARS))).toBe(true);
    expect(parse("a".repeat(MAX_MESSAGE_CHARS + 1))).toBe(false);
  });

  it("lets send_message ask a question, defaulting to a plain message", () => {
    const parse = (kind?: string) =>
      sendMessageSpec.input.safeParse({
        sessionId: "ses_parent",
        text: "Which host is in scope?",
        kind,
        toolCallDescription: "x",
      });
    expect(parse().data?.kind).toBe("message");
    expect(parse("question").data?.kind).toBe("question");
    expect(parse("order").success).toBe(false);
    expect(sendMessageSpec.description).toContain("or to your parent");
    expect(sendMessageSpec.input.shape.sessionId.description).toContain(
      "parent",
    );
  });

  it("tells the model completion arrives as a message and not to poll", () => {
    for (const spec of [listSessionsSpec, readSessionSpec, sendMessageSpec]) {
      expect(spec.description).toContain("completion to you as a message");
      expect(spec.description).toContain("do not poll");
    }
    const spawn = spawnAgent({
      spawnableAgents: [
        {
          name: "worker",
          description: "Works.",
          prompt: { system: "Work." },
          tools: [],
          skills: [],
          limits: { steps: 1 },
        },
      ],
    } as unknown as ToolContext);
    const wait = (
      asSchema(spawn.inputSchema).jsonSchema as {
        properties: Record<string, { default?: unknown; description?: string }>;
      }
    ).properties.wait;
    expect(wait?.default).toBe(true);
    expect(wait?.description).toContain("delivered to you as a message");
    expect(wait?.description).toContain("do not sleep or poll");
  });
});

describe("session tools", () => {
  it("report the backend unavailable instead of failing when none is mounted", async () => {
    const ctx = context();
    for (const [tool, input] of [
      [listSessions(ctx), { parentId: "current", limit: 20 }],
      [readSession(ctx), { sessionId: "ses_child", limit: 20, full: false }],
      [searchSessions(ctx), { scope: { tree: "current" }, query: "x" }],
      [sendMessage(ctx), { sessionId: "ses_child", text: "hi" }],
    ] as const) {
      await expect(execute(tool, input)).resolves.toMatchObject({
        success: false,
        error: "sessions_unavailable",
      });
    }
  });

  describe("read_session NotFound streaks", () => {
    const sessionId = "ses_child";
    const input = { sessionId, limit: 20, full: false };
    const terminal = {
      success: false,
      error: "session_not_found",
      sessionId,
      message: expect.stringContaining("Do not retry"),
    };

    it.each([
      [
        "error name",
        Object.assign(new Error("Not found"), {
          name: "NotFoundError",
        }),
      ],
      ["error code", { code: "NOT_FOUND" }],
      ["HTTP status", { status: 404 }],
      ["error message", new Error("Session not found")],
    ])("returns a terminal result on the third miss (%s)", async (_, error) => {
      const read = vi.fn<SessionBackend["read"]>().mockRejectedValue(error);
      const tool = readSession(context({ read }));
      await expect(execute(tool, input)).rejects.toBe(error);
      await expect(execute(tool, input)).rejects.toBe(error);
      await expect(execute(tool, input)).resolves.toEqual(terminal);
      await expect(execute(tool, input)).resolves.toEqual(terminal);
    });

    it("caps misses from the local backend and still reads an empty transcript", async () => {
      const ctx = context();
      const tool = readSession(
        context(createLocalSessionBackend({ session: ctx.session })),
      );
      await expect(execute(tool, input)).rejects.toThrow(
        "Session ses_child not found",
      );
      await expect(execute(tool, input)).rejects.toThrow(
        "Session ses_child not found",
      );
      await expect(execute(tool, input)).resolves.toEqual(terminal);
      await expect(
        execute(tool, { ...input, sessionId: "current" }),
      ).resolves.toMatchObject({
        session: { id: ctx.session.id },
        entries: [],
      });
    });

    it("counts interleaved session IDs independently", async () => {
      const error = Object.assign(new Error("Session not found"), {
        status: 404,
      });
      const read = vi.fn<SessionBackend["read"]>().mockRejectedValue(error);
      const tool = readSession(context({ read }));
      const other = { ...input, sessionId: "ses_other" };
      await expect(execute(tool, input)).rejects.toBe(error);
      await expect(execute(tool, other)).rejects.toBe(error);
      await expect(execute(tool, input)).rejects.toBe(error);
      await expect(execute(tool, other)).rejects.toBe(error);
      await expect(execute(tool, input)).resolves.toEqual(terminal);
      await expect(execute(tool, other)).resolves.toEqual({
        ...terminal,
        sessionId: other.sessionId,
      });
    });

    it("starts a new streak after a successful read or a different error", async () => {
      const notFound = Object.assign(new Error("Session not found"), {
        status: 404,
      });
      const failure = new Error("Session service unavailable");
      const ctx = context();
      const page = await createLocalSessionBackend({
        session: { ...ctx.session, id: sessionId },
      }).read({ sessionId: "current" }, input);
      const read = vi.fn<SessionBackend["read"]>().mockRejectedValue(notFound);
      const tool = readSession(context({ read }));
      await expect(execute(tool, input)).rejects.toBe(notFound);
      await expect(execute(tool, input)).rejects.toBe(notFound);
      read.mockResolvedValueOnce(page);
      await expect(execute(tool, input)).resolves.toBe(page);
      await expect(execute(tool, input)).rejects.toBe(notFound);
      await expect(execute(tool, input)).rejects.toBe(notFound);
      read.mockRejectedValueOnce(failure);
      await expect(execute(tool, input)).rejects.toBe(failure);
      await expect(execute(tool, input)).rejects.toBe(notFound);
      await expect(execute(tool, input)).rejects.toBe(notFound);
      await expect(execute(tool, input)).resolves.toEqual(terminal);
    });
  });

  it("pass 'current' through for the host to resolve", async () => {
    const list = vi.fn(async () => ({ items: [] }));
    const search = vi.fn(async () => ({ hits: [] }));
    const ctx = context({ list, search } as unknown as SessionBackend);
    await execute(listSessions(ctx), { parentId: "current", limit: 5 });
    await execute(searchSessions(ctx), {
      scope: { tree: "current" },
      query: "token",
    });
    expect(list).toHaveBeenCalledWith(
      { parentId: "current" },
      { cursor: undefined, limit: 5 },
    );
    expect(search).toHaveBeenCalledWith(
      { tree: "current" },
      "token",
      undefined,
    );
  });

  it("tells the model a finished agent is continued, and send_message says when it was", async () => {
    expect(sendMessageSpec.description).toContain(
      "A finished agent is continued: your message starts it again with its earlier context, and it reports back as when it first finished.",
    );
    expect(sendMessageSpec.description).not.toContain("refused");
    const send = vi.fn<SessionBackend["send"]>().mockResolvedValue({
      messageId: "msg_1",
      continued: true,
      generation: 1,
    });
    await expect(
      execute(sendMessage(context({ send })), {
        sessionId: "ses_child",
        text: "Retest with the new token.",
      }),
    ).resolves.toEqual({
      success: true,
      messageId: "msg_1",
      continued: true,
      generation: 1,
    });
  });

  it("send_message reports a refusal as a failure the model can read", async () => {
    const send = vi
      .fn<SessionBackend["send"]>()
      .mockResolvedValueOnce({ messageId: "msg_1" })
      .mockResolvedValueOnce({ refused: "Session ses_done is not running." });
    const tool = sendMessage(context({ send }));
    const input = {
      sessionId: "ses_child",
      text: "Skip static assets.",
      kind: "question",
    };
    await expect(execute(tool, input)).resolves.toEqual({
      success: true,
      messageId: "msg_1",
    });
    await expect(execute(tool, input)).resolves.toEqual({
      success: false,
      error: "refused",
      message: "Session ses_done is not running.",
    });
    expect(send).toHaveBeenCalledWith(
      { sessionId: "ses_child" },
      "Skip static assets.",
      "question",
    );
  });
});

describe("session tool rosters", () => {
  it("offers the session tools to the operator outside plan mode only", () => {
    for (const name of ["list_sessions", "read_session", "search_sessions"]) {
      expect(ALL_TOOL_NAMES).toContain(name);
      expect(PLAN_MODE_TOOL_NAMES).not.toContain(name);
    }
  });

  it("lets the operator answer and message the workers it starts, outside plan mode only", () => {
    expect(ALL_TOOL_NAMES).toContain("send_message");
    expect(PLAN_MODE_TOOL_NAMES).not.toContain("send_message");
  });
});
