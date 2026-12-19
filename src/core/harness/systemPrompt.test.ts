import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { LanguageModelV3StreamPart } from "@ai-sdk/provider";
import { jsonSchema, simulateReadableStream, stepCountIs, tool } from "ai";
import { MockLanguageModelV3 } from "ai/test";
import { afterEach, expect, it, vi } from "vitest";

const state: { model?: MockLanguageModelV3 } = {};
vi.mock("../ai/utils", async () => ({
  ...(await vi.importActual<typeof import("../ai/utils")>("../ai/utils")),
  getProviderModel: () => state.model,
}));

import { AgentEventBus, type AgentEventMap } from "../eventBus";
import type { SessionInfo } from "../session";
import { OffensiveSecurityAgent } from "./offensiveSecurityAgent";

const roots: string[] = [];
afterEach(() => {
  for (const root of roots.splice(0))
    rmSync(root, { recursive: true, force: true });
});
function session(): SessionInfo {
  const rootPath = mkdtempSync(join(tmpdir(), "apex-system-prompt-"));
  roots.push(rootPath);
  for (const dir of ["pocs", "findings", "logs"])
    mkdirSync(join(rootPath, dir));
  return {
    id: "ses_prompt",
    version: "1",
    targets: [],
    time: { created: 0, updated: 0 },
    rootPath,
    logsPath: join(rootPath, "logs"),
    findingsPath: join(rootPath, "findings"),
    pocsPath: join(rootPath, "pocs"),
    scratchpadPath: rootPath,
  };
}
it.each([
  { saved: false, history: false },
  { saved: false, history: true },
  { saved: true, history: true },
])("announces the exact system prompt (saved=$saved, history=$history)", async ({
  saved,
  history,
}) => {
  let sentSystem: string | undefined;
  state.model = new MockLanguageModelV3({
    doStream: async ({ prompt }) => {
      sentSystem = prompt.find((message) => message.role === "system")?.content;
      return {
        stream: simulateReadableStream<LanguageModelV3StreamPart>({
          chunks: [
            { type: "stream-start", warnings: [] },
            { type: "text-start", id: "text" },
            { type: "text-delta", id: "text", delta: "Cedar." },
            { type: "text-end", id: "text" },
            {
              type: "finish",
              finishReason: { unified: "stop", raw: "stop" },
              usage: {
                inputTokens: {
                  total: 1,
                  noCache: 1,
                  cacheRead: 0,
                  cacheWrite: 0,
                },
                outputTokens: { total: 1, text: 1, reasoning: undefined },
              },
            },
          ],
        }),
      };
    },
  });
  const bus = new AgentEventBus();
  const systems: AgentEventMap["system-prompt"][] = [];
  const prompts: AgentEventMap["run-prompt"][] = [];
  bus.on("system-prompt", (event) => systems.push(event));
  bus.on("run-prompt", (event) => prompts.push(event));
  const original =
    "Original writing instructions.\n\nWorkspace: /original/session";
  const agent = new OffensiveSecurityAgent({
    system: "Write a concise answer.",
    ...(saved ? { systemPrompt: original } : {}),
    prompt: "Continue the conversation.",
    ...(history
      ? {
          messages: [
            { role: "user" as const, content: "Remember the word cedar." },
          ],
        }
      : {}),
    model: "claude-haiku-4-5",
    toolProtocol: "direct",
    activeTools: [],
    session: session(),
    eventBus: bus,
  });
  await agent.consume();
  await agent.drained;
  if (history) expect(prompts).toEqual([]);
  else {
    expect(prompts).toHaveLength(1);
    expect(prompts[0]).toMatchObject({
      text: "Continue the conversation.",
      system: sentSystem,
    });
  }
  expect(systems).toEqual([{ system: sentSystem, sessionId: "ses_prompt" }]);
  if (saved) expect(sentSystem).toBe(original);
  else expect(sentSystem).toContain("Write a concise answer.");
});

it.each([
  false,
  true,
])("persists the finalized model policy exactly once across resume (history=%s)", async (history) => {
  const sentSystems: string[] = [];
  state.model = new MockLanguageModelV3({
    doStream: async ({ prompt }) => {
      const system = prompt.find((message) => message.role === "system");
      if (!system) throw new Error("Mock provider received no system prompt");
      sentSystems.push(system.content);
      return {
        stream: simulateReadableStream<LanguageModelV3StreamPart>({
          chunks: [
            { type: "stream-start", warnings: [] },
            { type: "text-start", id: "text" },
            { type: "text-delta", id: "text", delta: "Cedar." },
            { type: "text-end", id: "text" },
            {
              type: "finish",
              finishReason: { unified: "stop", raw: "stop" },
              usage: {
                inputTokens: {
                  total: 1,
                  noCache: 1,
                  cacheRead: 0,
                  cacheWrite: 0,
                },
                outputTokens: { total: 1, text: 1, reasoning: undefined },
              },
            },
          ],
        }),
      };
    },
  });
  const bus = new AgentEventBus();
  const systems: AgentEventMap["system-prompt"][] = [];
  const prompts: AgentEventMap["run-prompt"][] = [];
  bus.on("system-prompt", (event) => systems.push(event));
  bus.on("run-prompt", (event) => prompts.push(event));
  const shared = {
    system: "Write a concise answer.",
    prompt: "Remember cedar.",
    model: "deepseek/deepseek-chat" as const,
    toolProtocol: "direct" as const,
    activeTools: ["echo"],
    extraTools: {
      echo: tool({
        description: "Echo a word.",
        inputSchema: jsonSchema<{ word: string }>({
          type: "object",
          properties: { word: { type: "string" } },
          required: ["word"],
        }),
        execute: async ({ word }) => word,
      }),
    },
    session: session(),
    eventBus: bus,
  };
  const first = new OffensiveSecurityAgent({
    ...shared,
    stopWhen: stepCountIs(2),
    onTurnCandidate: async (candidate) =>
      candidate.completedSteps === 1
        ? {
            action: "continue",
            messages: [{ role: "user", content: "Confirm the word." }],
          }
        : { action: "accept" },
    ...(history
      ? { messages: [{ role: "user" as const, content: "Remember cedar." }] }
      : {}),
  });
  await first.consume();
  await first.drained;
  expect(systems).toEqual([
    { system: sentSystems[0], sessionId: "ses_prompt" },
  ]);
  expect(sentSystems).toHaveLength(2);
  expect(sentSystems[1]).toBe(sentSystems[0]);
  expect(sentSystems[0].match(/CRITICAL TOOL-CALLING RULE:/g)).toHaveLength(1);
  expect(prompts).toHaveLength(history ? 0 : 1);
  if (!history) expect(prompts[0].system).toBe(sentSystems[0]);
  const resumed = new OffensiveSecurityAgent({
    ...shared,
    system: "Changed host instructions.",
    systemPrompt: systems[0].system,
    messages: [
      { role: "user", content: "Remember cedar." },
      { role: "assistant", content: "Cedar." },
      { role: "user", content: "Which word?" },
    ],
  });
  await resumed.consume();
  await resumed.drained;
  expect(systems).toHaveLength(2);
  expect(sentSystems).toEqual([
    systems[0].system,
    systems[0].system,
    systems[0].system,
  ]);
  expect(systems[1].system).toBe(systems[0].system);
  expect(prompts).toHaveLength(history ? 0 : 1);
});
