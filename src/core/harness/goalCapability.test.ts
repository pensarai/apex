import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { LanguageModelV3StreamPart } from "@ai-sdk/provider";
import { simulateReadableStream, stepCountIs, tool } from "ai";
import { MockLanguageModelV3 } from "ai/test";
import { afterEach, expect, it, vi } from "vitest";
import { z } from "zod";
import {
  createGoal,
  endGoal,
  type Goal,
  type NativeGoalBinding,
} from "../goals";
import type { NativeAgentConfig } from "../registry/agentConfig";
import {
  type AgentFromConfigOptions,
  createAgentFromConfig,
} from "./agentRunner";
import { OffensiveSecurityAgent } from "./offensiveSecurityAgent";
import type { OffensiveSecurityAgentInput } from "./types";

const state: { model?: MockLanguageModelV3 } = {};
vi.mock("../ai/utils", async () => ({
  ...(await vi.importActual<typeof import("../ai/utils")>("../ai/utils")),
  getProviderModel: () => state.model,
}));
const fixtures: { root: string; agent: OffensiveSecurityAgent<unknown> }[] = [];
afterEach(async () => {
  for (const { root, agent } of fixtures.splice(0)) {
    await agent.drained.catch(() => {});
    rmSync(root, { recursive: true, force: true });
  }
});
function resultCall(index: number, name: string, input: unknown) {
  return {
    stream: simulateReadableStream<LanguageModelV3StreamPart>({
      chunks: [
        { type: "stream-start", warnings: [] },
        {
          type: "tool-call",
          toolCallId: `candidate-${index}`,
          toolName: name,
          input: JSON.stringify(input),
        },
        {
          type: "finish",
          finishReason: { unified: "tool-calls", raw: "tool_calls" },
          usage: {
            inputTokens: {
              total: 100,
              noCache: 100,
              cacheRead: 0,
              cacheWrite: 0,
            },
            outputTokens: { total: 10, text: 10, reasoning: undefined },
          },
        },
      ],
    }),
  };
}
function makeAgent(
  extra: Partial<OffensiveSecurityAgentInput<unknown> & AgentFromConfigOptions>,
  config?: NativeAgentConfig,
) {
  const root = mkdtempSync(join(tmpdir(), "apex-candidate-"));
  const options = {
    prompt: "Original task",
    system: "Fixed system",
    model: "claude-haiku-4-5",
    toolProtocol: "direct",
    activeTools: ["response"],
    responseSchema: z.object({ answer: z.number() }),
    stopWhen: stepCountIs(3),
    session: {
      id: "ses_candidate",
      version: "1",
      time: { created: 0, updated: 0 },
      rootPath: root,
      targets: [],
      pocsPath: join(root, "pocs"),
      findingsPath: join(root, "findings"),
      logsPath: join(root, "logs"),
      scratchpadPath: root,
    },
    ...extra,
  } satisfies OffensiveSecurityAgentInput<unknown> & AgentFromConfigOptions;
  const agent = config
    ? createAgentFromConfig(config, {}, options)
    : new OffensiveSecurityAgent(options);
  fixtures.push({ root, agent });
  return agent;
}

const config: NativeAgentConfig = {
  name: "goal-utility",
  description: "An unrelated utility with an optional host-owned goal",
  tools: [],
  skills: [],
  goals: true,
  limits: { steps: 3 },
  prompt: { system: "Fixed utility instructions", task: () => "Original task" },
  runEndingTools: ["http_request"],
};
const claim = {
  status: "blocked",
  summary: "The required fixture input is unavailable",
};

it("sends a claim and its trusted goal identity through the shared awaited boundary", async () => {
  let goal: Goal = createGoal({
    sessionId: "ses_candidate",
    objective: "Inspect the fixture",
  });
  const id = goal.id;
  const load = vi.fn(async () => goal);
  const onTurnCandidate = vi.fn<NativeGoalBinding["onTurnCandidate"]>(
    async (candidate) => {
      expect(candidate).toMatchObject({
        toolName: "update_goal",
        input: claim,
        result: { recorded: true, goalId: id },
        canContinue: true,
      });
      goal = endGoal(goal, "blocked", "agent_blocked", claim.summary);
      return { action: "accept" };
    },
  );
  state.model = new MockLanguageModelV3({
    doStream: async () => resultCall(1, "update_goal", claim),
  });
  const agent = makeAgent({ goalHost: { load, onTurnCandidate } }, config);

  await expect(agent.consume()).resolves.toBeUndefined();
  expect(load).toHaveBeenCalledExactlyOnceWith("ses_candidate");
  expect(onTurnCandidate).toHaveBeenCalledTimes(1);
  expect(goal.status).toBe("blocked");
});

it("lets the host reject an inactive claim and continue ordinary work without changing its prefix or caps", async () => {
  const prefixes: unknown[] = [];
  const rosters: unknown[] = [];
  const candidates: string[] = [];
  state.model = new MockLanguageModelV3({
    doStream: async ({ prompt, tools }) => {
      prefixes.push(prompt.filter((message) => message.role === "system"));
      rosters.push(tools);
      return prefixes.length === 1
        ? resultCall(1, "update_goal", claim)
        : resultCall(2, "http_request", { answer: 2 });
    },
  });
  const agent = makeAgent(
    {
      goalHost: {
        load: async () => null,
        onTurnCandidate: async (candidate) => {
          if (candidate.kind === "stop")
            throw new Error("Expected an ending tool");
          candidates.push(candidate.toolName);
          expect(candidate.canContinue).toBe(true);
          if (candidate.toolName === "update_goal") {
            expect(candidate.result).toMatchObject({ recorded: false });
            expect(candidate.result).not.toHaveProperty("goalId");
            return {
              action: "continue",
              messages: [
                {
                  role: "user",
                  content: "There is no active goal; finish the ordinary task.",
                },
              ],
            };
          }
          return { action: "accept" };
        },
      },
      extraTools: {
        http_request: tool({
          inputSchema: z.object({ answer: z.number() }),
          execute: async (input) => input,
        }),
      },
    },
    config,
  );

  await expect(agent.consume()).resolves.toBeUndefined();
  expect(candidates).toEqual(["update_goal", "http_request"]);
  expect(prefixes).toHaveLength(2);
  expect(prefixes[1]).toEqual(prefixes[0]);
  expect(rosters[1]).toEqual(rosters[0]);
});
