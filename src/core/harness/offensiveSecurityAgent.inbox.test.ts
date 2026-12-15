import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { LanguageModelV3StreamPart } from "@ai-sdk/provider";
import { simulateReadableStream, stepCountIs } from "ai";
import { MockLanguageModelV3 } from "ai/test";
import { afterEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";
import type { RunContextRecorder } from "../runtime/runContext";
import { LocalBackends } from "../tools/backends/local";
import type { ToolContext } from "../tools/types";
import type { AgentInbox, InboundMessage } from "./inbox";
import { InProcessInbox, inboxFor } from "./inProcessInbox";
import { OffensiveSecurityAgent } from "./offensiveSecurityAgent";
import type { OffensiveSecurityAgentInput } from "./types";

const state: { model?: MockLanguageModelV3 } = {};
vi.mock("../ai/utils", async () => ({
  ...(await vi.importActual<typeof import("../ai/utils")>("../ai/utils")),
  getProviderModel: () => state.model,
}));

const roots: string[] = [];
afterEach(() => {
  for (const root of roots.splice(0))
    rmSync(root, { recursive: true, force: true });
});
const usage = {
  inputTokens: { total: 100, noCache: 100, cacheRead: 0, cacheWrite: 0 },
  outputTokens: { total: 10, text: 10, reasoning: undefined },
};
function response(chunks: LanguageModelV3StreamPart[], tools = false) {
  return {
    stream: simulateReadableStream<LanguageModelV3StreamPart>({
      chunks: [
        { type: "stream-start", warnings: [] },
        ...chunks,
        {
          type: "finish",
          finishReason: {
            unified: tools ? "tool-calls" : "stop",
            raw: tools ? "tool_calls" : "stop",
          },
          usage,
        },
      ],
    }),
  };
}
function textResponse(text: string) {
  return response([
    { type: "text-start", id: "text" },
    { type: "text-delta", id: "text", delta: text },
    { type: "text-end", id: "text" },
  ]);
}
function command(id: string, command: string, background = false) {
  return response(
    [
      {
        type: "tool-call",
        toolCallId: id,
        toolName: "execute_command",
        input: JSON.stringify({ command, background, toolCallDescription: id }),
      },
    ],
    true,
  );
}
function makeAgent(extra: Partial<OffensiveSecurityAgentInput<void>> = {}) {
  const rootPath = mkdtempSync(join(tmpdir(), "apex-inbox-agent-"));
  roots.push(rootPath);
  for (const dir of ["pocs", "findings", "logs"])
    mkdirSync(join(rootPath, dir));
  return new OffensiveSecurityAgent({
    prompt: "Work the target",
    model: "claude-haiku-4-5",
    toolProtocol: "direct",
    activeTools: ["execute_command"],
    stopWhen: stepCountIs(10),
    session: {
      id: "ses_inbox",
      rootPath,
      targets: ["https://example.com"],
      pocsPath: join(rootPath, "pocs"),
      findingsPath: join(rootPath, "findings"),
      logsPath: join(rootPath, "logs"),
      scratchpadPath: rootPath,
    },
    ...extra,
  } as OffensiveSecurityAgentInput<void>);
}

class FakeInbox implements AgentInbox {
  queue: InboundMessage[] = [];
  say(text: string) {
    this.queue.push({
      id: `msg_${text}`,
      origin: "user",
      from: { userId: "u_1", name: "Ada" },
      text,
      createdAt: "2026-12-12T00:00:00Z",
    });
  }
  async drain() {
    return this.queue.splice(0);
  }
}

const recorder: RunContextRecorder = {
  checkpoint: async () => {},
  flush: async () => {},
  latest: () => undefined,
};

describe("inbox delivery", () => {
  it("injects a message pushed between steps before the next model call and persists it at its offset", async () => {
    const inbox = new FakeInbox();
    let calls = 0;
    state.model = new MockLanguageModelV3({
      doStream: async ({ prompt }) => {
        calls++;
        if (calls === 1) {
          inbox.say("focus on /admin");
          return command("first", "printf one");
        }
        const text = JSON.stringify(prompt);
        expect(text).toContain(
          "[Message from Ada, who controls this run. Delivered while you were working.]\\nfocus on /admin",
        );
        expect(text.indexOf("one")).toBeLessThan(text.indexOf("focus on"));
        return textResponse("Done.");
      },
    });
    const agent = makeAgent({ inbox });
    await agent.consume();
    expect(calls).toBe(2);
    const messages = JSON.parse(
      readFileSync(join(agent.session.rootPath, "messages.json"), "utf8"),
    ) as { role: string; content: unknown }[];
    const at = messages.findIndex((m) =>
      JSON.stringify(m.content).includes("focus on /admin"),
    );
    expect(messages[at - 1].role).toBe("tool");
    expect(messages[at].role).toBe("user");
  });

  it("delivers a message pushed mid-tool after that tool's result, never before", async () => {
    const inbox = new FakeInbox();
    let calls = 0;
    state.model = new MockLanguageModelV3({
      doStream: async ({ prompt }) => {
        calls++;
        if (calls === 1) {
          setTimeout(() => inbox.say("mid-tool note"), 100);
          return command("slow", "sleep 0.4; printf slow-result");
        }
        const text = JSON.stringify(prompt);
        expect(text.indexOf("slow-result")).toBeGreaterThan(-1);
        expect(text.indexOf("slow-result")).toBeLessThan(
          text.indexOf("mid-tool note"),
        );
        return textResponse("Done.");
      },
    });
    await makeAgent({ inbox }).consume();
    expect(calls).toBe(2);
  });

  it("still delivers under a context recorder, where BackgroundJobs is refused", async () => {
    const inbox = new FakeInbox();
    let calls = 0;
    state.model = new MockLanguageModelV3({
      doStream: async ({ prompt }) => {
        calls++;
        if (calls === 1) {
          inbox.say("recorded note");
          return command("first", "printf one");
        }
        expect(JSON.stringify(prompt)).toContain("recorded note");
        return textResponse("Done.");
      },
    });
    await makeAgent({ inbox, contextRecorder: recorder }).consume();
    expect(calls).toBe(2);
  });

  it("continues after a final answer when a message arrives, then ends once drained", async () => {
    const inbox = new FakeInbox();
    let calls = 0;
    state.model = new MockLanguageModelV3({
      doStream: async ({ prompt }) => {
        calls++;
        if (calls === 1) {
          inbox.say("one more thing");
          return textResponse("Finished.");
        }
        expect(JSON.stringify(prompt)).toContain("one more thing");
        return textResponse("Handled.");
      },
    });
    await makeAgent({ inbox }).consume();
    expect(calls).toBe(2);
  });

  it("reads a queued message when the final answer hits the output limit", async () => {
    const inbox = new FakeInbox();
    let calls = 0;
    state.model = new MockLanguageModelV3({
      doStream: async ({ prompt }) => {
        calls++;
        if (calls === 1) {
          inbox.say("one more thing");
          return {
            stream: simulateReadableStream<LanguageModelV3StreamPart>({
              chunks: [
                { type: "stream-start", warnings: [] },
                { type: "text-start", id: "text" },
                { type: "text-delta", id: "text", delta: "Finish" },
                { type: "text-end", id: "text" },
                {
                  type: "finish",
                  finishReason: { unified: "length", raw: "max_tokens" },
                  usage,
                },
              ],
            }),
          };
        }
        expect(JSON.stringify(prompt)).toContain("one more thing");
        return textResponse("Handled.");
      },
    });
    await makeAgent({ inbox }).consume();
    expect(calls).toBe(2);
  });

  it("gives a local run with backends and no host inbox its own inbox", async () => {
    let calls = 0;
    state.model = new MockLanguageModelV3({
      doStream: async ({ prompt }) => {
        calls++;
        if (calls === 1) {
          inboxFor("ses_inbox")?.push({
            id: "msg_local",
            origin: "system",
            text: "local note",
            createdAt: "2026-12-12T00:00:00Z",
          });
          return textResponse("Finished.");
        }
        expect(JSON.stringify(prompt)).toContain("local note");
        return textResponse("Handled.");
      },
    });
    await makeAgent({
      backends: LocalBackends({} as ToolContext),
    }).consume();
    expect(calls).toBe(2);
  });

  it("has no inbox under a recorder with no host inbox", async () => {
    let registered: unknown = "unchecked";
    state.model = new MockLanguageModelV3({
      doStream: async () => {
        registered = inboxFor("ses_inbox");
        return textResponse("Finished.");
      },
    });
    await makeAgent({ contextRecorder: recorder }).consume();
    expect(registered).toBeUndefined();
  });

  it("reads a queued message before a structured agent's response is accepted", async () => {
    const inbox = new InProcessInbox(() => false);
    const respond = (id: string) =>
      response(
        [
          {
            type: "tool-call",
            toolCallId: id,
            toolName: "response",
            input: JSON.stringify({ result: { summary: id } }),
          },
        ],
        true,
      );
    let calls = 0;
    state.model = new MockLanguageModelV3({
      doStream: async ({ prompt }) => {
        calls++;
        const text = JSON.stringify(prompt);
        if (calls === 1) {
          inbox.push({
            id: "msg_queued",
            origin: "user",
            from: { userId: "u_1", name: "Ada" },
            text: "also check /admin",
            delivery: "queue",
            createdAt: "2026-12-12T00:00:00Z",
          });
          return command("first", "printf one");
        }
        if (calls === 2) {
          expect(text).not.toContain("also check /admin");
          return respond("early");
        }
        expect(text).toContain(
          "1 queued message arrived; read it before giving your response.",
        );
        expect(text).toContain("also check /admin");
        return respond("final");
      },
    });
    const agent = makeAgent({
      inbox,
      activeTools: ["execute_command", "response"],
      responseSchema: z.object({ summary: z.string() }),
    } as Partial<OffensiveSecurityAgentInput<void>>);
    expect(await agent.consume()).toEqual({ summary: "final" });
    expect(calls).toBe(3);
  });

  it("reads a queued message before the last allowed step and accepts that step's response", async () => {
    const inbox = new InProcessInbox(() => false);
    const queued = (id: string, text: string) =>
      inbox.push({
        id,
        origin: "user",
        from: { userId: "u_1", name: "Ada" },
        text,
        delivery: "queue",
        createdAt: "2026-12-12T00:00:00Z",
      });
    let calls = 0;
    state.model = new MockLanguageModelV3({
      doStream: async ({ prompt }) => {
        calls++;
        if (calls === 1) {
          queued("msg_before", "also check /admin");
          return command("first", "printf one");
        }
        expect(JSON.stringify(prompt)).toContain("also check /admin");
        queued("msg_during", "and /billing");
        return response(
          [
            {
              type: "tool-call",
              toolCallId: "r1",
              toolName: "response",
              input: JSON.stringify({ result: { summary: "done" } }),
            },
          ],
          true,
        );
      },
    });
    const agent = makeAgent({
      inbox,
      stopWhen: stepCountIs(2),
      activeTools: ["execute_command", "response"],
      responseSchema: z.object({ summary: z.string() }),
    } as Partial<OffensiveSecurityAgentInput<void>>);
    expect(await agent.consume()).toEqual({ summary: "done" });
    expect(calls).toBe(2);
    expect(
      (await inbox.drain({ wait: false, mode: "all" })).map((m) => m.id),
    ).toEqual(["msg_during"]);
  });

  it("reports each delivered message on the bus", async () => {
    const inbox = new FakeInbox();
    inbox.say("hello");
    state.model = new MockLanguageModelV3({
      doStream: async () => textResponse("Finished."),
    });
    const agent = makeAgent({ inbox });
    const delivered: unknown[] = [];
    agent.eventBus.on("message-delivered", (event) => delivered.push(event));
    await agent.consume();
    expect(delivered).toEqual([
      {
        message: expect.objectContaining({ id: "msg_hello" }),
        subagentId: undefined,
        sessionId: "ses_inbox",
      },
    ]);
  });

  it("hands the run's abort signal to the idle wait", async () => {
    const inbox = new FakeInbox();
    const drain = vi.spyOn(inbox, "drain");
    const controller = new AbortController();
    state.model = new MockLanguageModelV3({
      doStream: async () => textResponse("Finished."),
    });
    await makeAgent({ inbox, abortSignal: controller.signal }).consume();
    expect(drain).toHaveBeenCalledWith({
      wait: true,
      signal: controller.signal,
    });
  });
});
