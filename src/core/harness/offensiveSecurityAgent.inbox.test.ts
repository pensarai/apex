import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { LanguageModelV3StreamPart } from "@ai-sdk/provider";
import { hasToolCall, simulateReadableStream, stepCountIs, tool } from "ai";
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

const fixtures: { rootPath: string; agent?: OffensiveSecurityAgent<void> }[] =
  [];
afterEach(async () => {
  const finished = fixtures.splice(0);
  await Promise.all(finished.map(({ agent }) => agent?.drained));
  for (const { rootPath } of finished)
    rmSync(rootPath, { recursive: true, force: true });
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
  const fixture: (typeof fixtures)[number] = { rootPath };
  fixtures.push(fixture);
  for (const dir of ["pocs", "findings", "logs"])
    mkdirSync(join(rootPath, dir));
  fixture.agent = new OffensiveSecurityAgent({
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
  return fixture.agent;
}

class FakeInbox implements AgentInbox {
  queue: InboundMessage[] = [];
  delivered = vi.fn();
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
  it("sends a continued run's queued message before its first model call", async () => {
    const inbox = new InProcessInbox(() => false);
    inbox.push({
      id: "msg_follow_up",
      origin: "agent",
      from: { sessionId: "ses_lead" },
      text: "Retest /admin with the new token.",
      delivery: "queue",
      createdAt: "2026-12-14T00:00:00Z",
    });
    const prompts: string[] = [];
    state.model = new MockLanguageModelV3({
      doStream: async ({ prompt }) => {
        prompts.push(JSON.stringify(prompt));
        return textResponse("Retested.");
      },
    });
    await makeAgent({
      inbox,
      messages: [
        { role: "user", content: "Work the target" },
        { role: "assistant", content: "Finished the first pass." },
      ],
    }).consume();
    expect(prompts[0]).toContain("Retest /admin with the new token.");
    expect(prompts[0].indexOf("Finished the first pass.")).toBeLessThan(
      prompts[0].indexOf("Retest /admin"),
    );
  });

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
    // Its task is saved as its first message, so a continuation replays it as is.
    expect(messages[0]).toEqual({ role: "user", content: "Work the target" });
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

  describe("a structured response with background children", () => {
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
    const worker = {
      childId: "ses_bg",
      name: "worker-1",
      parentId: "ses_inbox",
      startedAt: "",
    };
    const spawnerWith = (live: { current: object[] }) => ({
      spawn: vi.fn(),
      start: vi.fn(),
      spawnMany: vi.fn(),
      liveChildren: () => live.current,
      stop: vi.fn(async () => {
        live.current = [];
        return { status: "stopped" as const };
      }),
    });

    it("is refused while one runs and accepted once it completes", async () => {
      const live = { current: [worker] as object[] };
      let calls = 0;
      state.model = new MockLanguageModelV3({
        doStream: async ({ prompt }) => {
          calls++;
          if (calls === 1) return respond("early");
          expect(JSON.stringify(prompt)).toContain(
            "Background agents you started are still running: worker-1 (ses_bg).",
          );
          live.current = [{ ...worker, childId: "ses_fg", blocking: true }];
          return respond("final");
        },
      });
      const spawner = spawnerWith(live);
      const agent = makeAgent({
        inbox: new InProcessInbox(() => false),
        subagentSpawner: spawner,
        activeTools: ["execute_command", "response"],
        responseSchema: z.object({ summary: z.string() }),
      } as Partial<OffensiveSecurityAgentInput<void>>);
      expect(await agent.consume()).toEqual({ summary: "final" });
      expect(calls).toBe(2);
      expect(spawner.stop).not.toHaveBeenCalled();
    });

    it("waits for a child's completion before offering a natural stop to the host", async () => {
      const live = { current: [worker] as object[] };
      const host = vi.fn(async () => ({ action: "accept" as const }));
      const inbox = new InProcessInbox(() => live.current.length > 0);
      const drain = inbox.drain.bind(inbox);
      const waiting = vi
        .spyOn(inbox, "drain")
        .mockImplementation(async (options) => {
          if (options.wait) {
            expect(host).not.toHaveBeenCalled();
            live.current = [];
            inbox.push({
              id: "child-complete",
              origin: "subagent-completed",
              outcome: "completed",
              from: { sessionId: "ses_bg", name: "worker-1" },
              text: "Verified child evidence",
              createdAt: "2026-12-18T00:00:00Z",
            });
          }
          return drain(options);
        });
      let calls = 0;
      state.model = new MockLanguageModelV3({
        doStream: async ({ prompt }) => {
          calls++;
          if (calls === 1) return respond("early");
          if (calls === 2) return textResponse("Waiting for the worker.");
          expect(calls).toBe(3);
          expect(JSON.stringify(prompt)).toContain("Verified child evidence");
          return respond("final");
        },
      });
      const spawner = spawnerWith(live);
      const agent = makeAgent({
        inbox,
        subagentSpawner: spawner,
        onTurnCandidate: host,
        activeTools: ["response"],
        responseSchema: z.object({ summary: z.string() }),
      } as Partial<OffensiveSecurityAgentInput<void>>);
      expect(await agent.consume()).toEqual({ summary: "final" });
      expect(waiting).toHaveBeenCalledWith(
        expect.objectContaining({ wait: true }),
      );
      expect(host).toHaveBeenCalledTimes(1);
      expect(host).toHaveBeenCalledWith(
        expect.objectContaining({ kind: "response", completedSteps: 3 }),
      );
      expect(spawner.stop).not.toHaveBeenCalled();
    });

    it("stops them and is accepted on the last allowed step", async () => {
      const live = { current: [worker] as object[] };
      let calls = 0;
      state.model = new MockLanguageModelV3({
        doStream: async () =>
          ++calls === 1 ? command("first", "printf one") : respond("done"),
      });
      const spawner = spawnerWith(live);
      const agent = makeAgent({
        inbox: new InProcessInbox(() => false),
        subagentSpawner: spawner,
        stopWhen: stepCountIs(2),
        activeTools: ["execute_command", "response"],
        responseSchema: z.object({ summary: z.string() }),
      } as Partial<OffensiveSecurityAgentInput<void>>);
      expect(await agent.consume()).toEqual({ summary: "done" });
      expect(spawner.stop).toHaveBeenCalledWith(
        "ses_inbox",
        "ses_bg",
        "parent",
      );
    });
  });

  describe("a run-ending tool other than response, with background children", () => {
    const call = (id: string, toolName: string) =>
      response(
        [
          {
            type: "tool-call",
            toolCallId: id,
            toolName,
            input: JSON.stringify({ summary: id }),
          },
        ],
        true,
      );
    const worker = {
      childId: "ses_bg",
      name: "worker-1",
      parentId: "ses_inbox",
      startedAt: "",
    };
    const setup = (extra: Partial<OffensiveSecurityAgentInput<void>> = {}) => {
      const live = { current: [worker] as object[] };
      const executed = vi.fn(async (_args: { summary: string }) => ({
        success: true,
      }));
      const spawner = {
        spawn: vi.fn(),
        start: vi.fn(),
        spawnMany: vi.fn(),
        liveChildren: () => live.current,
        stop: vi.fn(async () => {
          live.current = [];
          return { status: "stopped" as const };
        }),
      };
      const finishTool = tool({
        inputSchema: z.object({ summary: z.string() }),
        execute: executed,
      });
      const agent = makeAgent({
        inbox: new InProcessInbox(() => false),
        subagentSpawner: spawner,
        activeTools: ["execute_command", "write_report", "report_error"],
        extraTools: { write_report: finishTool, report_error: finishTool },
        runEndingTools: ["write_report"],
        ...extra,
      } as Partial<OffensiveSecurityAgentInput<void>>);
      return { agent, live, executed, spawner };
    };

    it("is refused while one runs and ends the run once it completes", async () => {
      let calls = 0;
      const { agent, live, executed, spawner } = setup();
      state.model = new MockLanguageModelV3({
        doStream: async ({ prompt }) => {
          calls++;
          if (calls === 1) return call("early", "write_report");
          expect(JSON.stringify(prompt)).toContain(
            "Background agents you started are still running: worker-1 (ses_bg). Wait for their completions",
          );
          expect(JSON.stringify(prompt)).toContain("Then call write_report.");
          live.current = [];
          return call("final", "write_report");
        },
      });
      await agent.consume();
      expect(calls).toBe(2);
      expect(executed).toHaveBeenCalledTimes(1);
      expect(executed).toHaveBeenCalledWith(
        { summary: "final" },
        expect.anything(),
      );
      expect(spawner.stop).not.toHaveBeenCalled();
    });

    it("stops them and is accepted on the last allowed step", async () => {
      let calls = 0;
      const { agent, executed, spawner } = setup({ stopWhen: stepCountIs(2) });
      state.model = new MockLanguageModelV3({
        doStream: async () =>
          ++calls === 1
            ? command("first", "printf one")
            : call("done", "write_report"),
      });
      await agent.consume();
      expect(spawner.stop).toHaveBeenCalledWith(
        "ses_inbox",
        "ses_bg",
        "parent",
      );
      expect(executed).toHaveBeenCalledTimes(1);
    });

    it("goes on when the tool declines, and ends once it accepts", async () => {
      let calls = 0;
      const { agent, live, executed } = setup();
      live.current = [];
      executed.mockResolvedValueOnce({
        success: false,
        message: "two issues are open",
      } as never);
      state.model = new MockLanguageModelV3({
        doStream: async ({ prompt }) => {
          if (++calls === 1) return call("declined", "write_report");
          expect(JSON.stringify(prompt)).toContain("two issues are open");
          return call("accepted", "write_report");
        },
      });
      await agent.consume();
      expect(calls).toBe(2);
      expect(executed).toHaveBeenCalledTimes(2);
    });

    it("does not hold back a tool the run did not declare as ending it", async () => {
      let calls = 0;
      const { agent, executed, spawner } = setup({
        stopWhen: [stepCountIs(10), hasToolCall("report_error")],
      });
      state.model = new MockLanguageModelV3({
        doStream: async () => {
          calls++;
          return call("failed", "report_error");
        },
      });
      await agent.consume();
      expect(calls).toBe(1);
      expect(executed).toHaveBeenCalledTimes(1);
      expect(spawner.stop).not.toHaveBeenCalled();
    });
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
    expect(inbox.delivered).toHaveBeenCalledWith(["msg_hello"]);
  });

  it("cancels background children still live when the run stops on its step cap", async () => {
    state.model = new MockLanguageModelV3({
      doStream: async () => command("first", "printf one"),
    });
    const cancelLive = vi.fn(() => [
      { childId: "ses_bg", parentId: "ses_inbox", startedAt: "" },
    ]);
    await makeAgent({
      stopWhen: stepCountIs(1),
      subagentSpawner: {
        spawn: vi.fn(),
        start: vi.fn(),
        liveChildren: () => [],
        spawnMany: vi.fn(),
        cancelLive,
      },
    }).consume();
    expect(cancelLive).toHaveBeenCalledWith("ses_inbox");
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

describe("a continued run whose saved history has no task", () => {
  const requests = () => {
    const sent: unknown[][] = [];
    state.model = new MockLanguageModelV3({
      doStream: async ({ prompt }) => {
        sent.push(prompt.filter((m) => m.role !== "system"));
        return textResponse("Done.");
      },
    });
    return sent;
  };
  const followUp = () => {
    const inbox = new InProcessInbox(() => false);
    inbox.push({
      id: "msg_next",
      origin: "agent",
      from: { sessionId: "ses_lead", relation: "parent" },
      text: "Now check /admin.",
      createdAt: "2026-12-14T00:00:00Z",
    });
    return inbox;
  };

  it("starts with its task, sent exactly as a fresh run sends it", async () => {
    const fresh = requests();
    await makeAgent().consume();

    const continued = requests();
    await makeAgent({
      inbox: followUp(),
      messages: [{ role: "assistant", content: "Finished the first pass." }],
    }).consume();

    // Only the moving last-message cache breakpoint differs: a fresh run's task is its last message.
    const { providerOptions: _, ...task } = fresh[0]?.[0] as {
      providerOptions?: unknown;
    };
    expect(JSON.stringify(continued[0]?.[0])).toBe(JSON.stringify(task));
    expect(continued[0]?.[1]).toMatchObject({ role: "assistant" });
  });

  it("leaves a history that already starts with its task as it is", async () => {
    const history = [
      { role: "user" as const, content: "Work the target" },
      { role: "assistant" as const, content: "Finished the first pass." },
    ];
    const continued = requests();
    await makeAgent({ inbox: followUp(), messages: history }).consume();

    expect(continued[0]?.slice(0, 2)).toEqual([
      { role: "user", content: [{ type: "text", text: "Work the target" }] },
      {
        role: "assistant",
        content: [{ type: "text", text: "Finished the first pass." }],
      },
    ]);
  });
});
