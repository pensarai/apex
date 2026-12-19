import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { LanguageModelV3StreamPart } from "@ai-sdk/provider";
import { simulateReadableStream } from "ai";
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
