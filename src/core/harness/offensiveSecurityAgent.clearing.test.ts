import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { LanguageModelV3StreamPart } from "@ai-sdk/provider";
import { type ModelMessage, simulateReadableStream } from "ai";
import { MockLanguageModelV3 } from "ai/test";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AgentEventBus, type AgentEventMap } from "../eventBus";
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

function textResponse(text: string) {
  return {
    stream: simulateReadableStream<LanguageModelV3StreamPart>({
      chunks: [
        { type: "stream-start", warnings: [] },
        { type: "text-start", id: "text" },
        { type: "text-delta", id: "text", delta: text },
        { type: "text-end", id: "text" },
        {
          type: "finish",
          finishReason: { unified: "stop", raw: "stop" },
          usage: {
            inputTokens: { total: 1, noCache: 1, cacheRead: 0, cacheWrite: 0 },
            outputTokens: { total: 1, text: 1, reasoning: undefined },
          },
        },
      ],
    }),
  };
}

function makeAgent(extra: Partial<OffensiveSecurityAgentInput<void>>) {
  const rootPath = mkdtempSync(join(tmpdir(), "apex-clearing-agent-"));
  roots.push(rootPath);
  for (const dir of ["pocs", "findings", "logs"])
    mkdirSync(join(rootPath, dir));
  return new OffensiveSecurityAgent({
    prompt: "Work the target",
    model: "claude-haiku-4-5",
    toolProtocol: "direct",
    activeTools: ["execute_command"],
    session: {
      id: "ses_clearing",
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

describe("tool results cleared to free context", () => {
  it("are announced once, with the step they apply to and the text the model was sent", async () => {
    const shot = (n: number): ModelMessage[] => [
      {
        role: "assistant",
        content: [
          {
            type: "tool-call",
            toolCallId: `shot-${n}`,
            toolName: "execute_command",
            input: {},
          },
        ],
      },
      {
        role: "tool",
        content: [
          {
            type: "tool-result",
            toolCallId: `shot-${n}`,
            toolName: "execute_command",
            output: {
              type: "content",
              value: [
                {
                  type: "image-data",
                  data: "A".repeat(1_000_000),
                  mediaType: "image/png",
                },
              ],
            },
          },
        ],
      },
    ];
    const bus = new AgentEventBus();
    const announced: AgentEventMap["tool-results-cleared"][] = [];
    bus.on("tool-results-cleared", (event) => announced.push(event));
    const sent: string[] = [];
    state.model = new MockLanguageModelV3({
      doStream: async ({ prompt }) => {
        sent.push(JSON.stringify(prompt));
        return textResponse("Done.");
      },
    });
    await makeAgent({
      eventBus: bus,
      streamIdFactory: (id) =>
        `${id.kind}:${"stepIndex" in id ? id.stepIndex : ""}`,
      messages: [
        { role: "user", content: "Work the target" },
        ...Array.from({ length: 10 }, (_, i) => shot(i + 1)).flat(),
        { role: "assistant", content: "Seen." },
        { role: "user", content: "Go on." },
      ],
    }).consume();

    expect(announced).toHaveLength(1);
    expect(announced[0]?.messageId).toBe("message:0");
    expect(announced[0]?.results.map((r) => r.toolCallId)).toEqual(
      [1, 2, 3, 4, 5, 6].map((n) => `shot-${n}`),
    );
    for (const { value } of announced[0]?.results ?? [])
      expect(sent[0]).toContain(JSON.stringify(value));
  });
});

describe("the run's event log", () => {
  it("records each tool call, result and delivered message its bus carries, its children's included", async () => {
    const bus = new AgentEventBus();
    const agent = makeAgent({ eventBus: bus });
    bus.emit("tool-call-complete", {
      toolCallId: "c1",
      toolName: "http_request",
      args: { url: "/a" },
    });
    bus.emit("tool-result", {
      toolCallId: "c1",
      toolName: "http_request",
      result: { status: 200 },
    });
    bus.emit("tool-result", {
      toolCallId: "c2",
      toolName: "document_vulnerability",
      result: { success: true },
      subagentId: "ses_child",
    });
    bus.emit("text-delta", { text: "not recorded" });
    await (
      agent as unknown as { writer: { waitForPendingWrites(): Promise<void> } }
    ).writer.waitForPendingWrites();
    const logged = readFileSync(
      join(agent.session.rootPath, "events.jsonl"),
      "utf8",
    )
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line));
    expect(logged.map((r) => [r.event, r.payload.toolCallId])).toEqual([
      ["tool-call-complete", "c1"],
      ["tool-result", "c1"],
      ["tool-result", "c2"],
    ]);
  });
});
