import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { LanguageModelV3StreamPart } from "@ai-sdk/provider";
import { type ModelMessage, simulateReadableStream, stepCountIs } from "ai";
import { MockLanguageModelV3 } from "ai/test";
import { afterEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { AgentEventBus, type BackgroundJobState } from "../eventBus";
import type { NormalizedFindingJudgeResult as FindingJudgeResult } from "../findings/judge";
import { type InboundMessage, toModelMessage } from "./inbox";
import { OffensiveSecurityAgent } from "./offensiveSecurityAgent";
import type { OffensiveSecurityAgentInput } from "./types";

const state: {
  model?: MockLanguageModelV3;
  judge?: () => Promise<FindingJudgeResult>;
} = {};
vi.mock("./agentRunner", async () => {
  const actual =
    await vi.importActual<typeof import("./agentRunner")>("./agentRunner");
  return {
    ...actual,
    createAgentFromConfig: (
      config: { name: string },
      ...args: [unknown, never]
    ) =>
      config.name === "finding-judge"
        ? { drained: Promise.resolve(), consume: () => state.judge?.() }
        : actual.createAgentFromConfig(config as never, ...args),
  };
});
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
  const rootPath = mkdtempSync(join(tmpdir(), "apex-background-agent-"));
  roots.push(rootPath);
  for (const dir of ["pocs", "findings", "logs"])
    mkdirSync(join(rootPath, dir));
  return new OffensiveSecurityAgent({
    prompt: "Run a slow scan, continue other work and report the completion",
    model: "claude-haiku-4-5",
    toolProtocol: "direct",
    activeTools: ["execute_command", "command_job"],
    stopWhen: stepCountIs(10),
    session: {
      id: "ses_background",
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

describe("managed command agent lifecycle", () => {
  it.each([
    false,
    true,
  ])("continues foreground work and wakes after a text-only answer with persisted results (hosted=%s)", async (hosted) => {
    const host = vi.fn(async () => ({ action: "accept" as const }));
    let calls = 0;
    state.model = new MockLanguageModelV3({
      doStream: async ({ prompt }) => {
        calls++;
        if (calls === 1)
          return command("slow", "sleep 0.6; printf background-finished", true);
        if (calls === 2) return command("other", "printf foreground-finished");
        if (calls === 3) {
          expect(JSON.stringify(prompt)).toContain("foreground-finished");
          expect(JSON.stringify(prompt)).not.toContain(
            "Background command completed",
          );
          return textResponse("Continuing once the scan finishes.");
        }
        expect(calls).toBe(4);
        expect(JSON.stringify(prompt)).toContain(
          "Background command completed",
        );
        expect(JSON.stringify(prompt)).toContain("background-finished");
        return textResponse("Scan result received.");
      },
    });
    const agent = makeAgent(hosted ? { onTurnCandidate: host } : {});
    const delivered: InboundMessage[] = [];
    agent.eventBus.on("message-delivered", ({ message }) =>
      delivered.push(message),
    );
    await agent.consume();
    expect(calls).toBe(4);
    expect(host).toHaveBeenCalledTimes(hosted ? 1 : 0);
    expect(await agent.streamResult.steps).toHaveLength(4);
    expect(await agent.streamResult.totalUsage).toMatchObject({
      inputTokens: 400,
      outputTokens: 40,
      totalTokens: 440,
    });
    const messages = readFileSync(
      join(agent.session.rootPath, "messages.json"),
      "utf8",
    );
    expect(messages).toContain("Background command completed");
    expect(messages).toContain("foreground-finished");
    expect(messages).toContain("Scan result received.");
    expect(delivered).toHaveLength(1);
    expect(delivered[0]).toMatchObject({
      origin: "background-command",
      from: { toolName: "command" },
    });
    const history = JSON.parse(messages) as ModelMessage[];
    const notice = toModelMessage(delivered[0]);
    expect(
      history.filter((message) => message.content === notice.content),
    ).toEqual([notice]);

    let resumedPrompt = "";
    state.model = new MockLanguageModelV3({
      doStream: async ({ prompt }) => {
        resumedPrompt = JSON.stringify(prompt);
        return textResponse("Resumed.");
      },
    });
    const resumed = makeAgent({ messages: history });
    const redelivered = vi.fn();
    resumed.eventBus.on("message-delivered", redelivered);
    await resumed.consume();
    expect(resumedPrompt.match(/Background command completed/g)).toHaveLength(
      1,
    );
    expect(resumedPrompt).toContain(
      JSON.stringify(notice.content).slice(1, -1),
    );
    expect(redelivered).not.toHaveBeenCalled();
    const savedAgain = JSON.parse(
      readFileSync(join(resumed.session.rootPath, "messages.json"), "utf8"),
    ) as ModelMessage[];
    expect(savedAgain.slice(0, history.length)).toEqual(history);
  });

  it("retains a completion injected between tool steps in later model context", async () => {
    let calls = 0;
    state.model = new MockLanguageModelV3({
      doStream: async ({ prompt }) => {
        calls++;
        if (calls === 1)
          return command("slow", "sleep 0.1; printf bg-result", true);
        if (calls === 2) return command("other", "sleep 0.3; printf fg-result");
        expect(JSON.stringify(prompt)).toContain(
          "Background command completed",
        );
        if (calls === 3) return command("third", "printf third-result");
        expect(calls).toBe(4);
        expect(
          JSON.stringify(prompt).match(/Background command completed/g),
        ).toHaveLength(1);
        return textResponse("All done.");
      },
    });
    await makeAgent().consume();
    expect(calls).toBe(4);
  });

  it.each([
    false,
    true,
  ])("honors the step limit without waiting for or restarting on background completion (hosted=%s)", async (hosted) => {
    let calls = 0;
    state.model = new MockLanguageModelV3({
      doStream: async () => {
        calls++;
        return command("slow", "sleep 30", true);
      },
    });
    await makeAgent({
      stopWhen: stepCountIs(1),
      ...(hosted
        ? { onTurnCandidate: async () => ({ action: "accept" as const }) }
        : {}),
    }).consume();
    expect(calls).toBe(1);
  });

  it("stops an idle background wait when the turn is cancelled", async () => {
    const controller = new AbortController();
    let calls = 0;
    state.model = new MockLanguageModelV3({
      doStream: async () => {
        calls++;
        if (calls === 1) return command("slow", "sleep 30", true);
        setTimeout(() => controller.abort(new Error("stop turn")), 100);
        return textResponse("Waiting for completion.");
      },
    });
    await expect(
      makeAgent({ abortSignal: controller.signal }).consume(),
    ).rejects.toThrow("stop turn");
    expect(calls).toBe(2);
  });
});

describe("background verdict agent lifecycle", () => {
  it.each([
    undefined,
    "pentest-worker",
  ])("delivers verdicts to %s and prevents premature structured completion", async (subagentId) => {
    let release: ((result: FindingJudgeResult) => void) | undefined;
    state.judge = () =>
      new Promise((resolve) => {
        release = resolve;
      });
    const bus = new AgentEventBus();
    const updates: BackgroundJobState[] = [];
    bus.on("background-job", (job) => updates.push(job));
    let calls = 0;
    const finalResponse = (summary: string) =>
      response(
        [
          {
            type: "tool-call",
            toolCallId: `response-${calls}`,
            toolName: "response",
            input: JSON.stringify({ result: { summary } }),
          },
        ],
        true,
      );
    state.model = new MockLanguageModelV3({
      doStream: async ({ prompt }) => {
        calls++;
        if (calls === 1)
          return response(
            [
              {
                type: "tool-call",
                toolCallId: "document",
                toolName: "document_vulnerability",
                input: JSON.stringify({
                  title: "Test claim",
                  description: "Fixture claim",
                  impact: "Fixture impact",
                  evidence: "Fixture evidence",
                  materiality: {
                    exploitPath: "Fixture",
                    securityImpact: "Fixture",
                    affectedAssetOrAbusePath: "Fixture",
                    falsePositiveRationale: "Fixture",
                  },
                  endpoint: "https://example.com",
                  remediation: "Fixture",
                  toolCallDescription: "Validate fixture",
                  pocName: "fixture",
                  pocType: "bash",
                  pocContent: "printf fixture",
                  pocDescription: "Fixture",
                  credentialIds: [],
                }),
              },
            ],
            true,
          );
        if (calls === 2) {
          await vi.waitFor(() => expect(release).toBeDefined());
          expect(JSON.stringify(prompt)).toContain('"status":"running"');
          return command("independent", "printf independent-work");
        }
        if (calls === 3) return finalResponse("Premature report");
        if (calls === 4) {
          expect(JSON.stringify(prompt)).toContain(
            "Background jobs still have pending results",
          );
          expect(JSON.stringify(prompt)).toContain("independent-work");
          setTimeout(
            () =>
              release!({
                decision: "contradicted",
                findingType: "vulnerability",
                confidence: 0.9,
                reasoning: "Impact not demonstrated",
                concerns: [],
                verificationSteps: [],
                toolEvidence: [],
                reproducedPoc: false,
                webResearchUsed: false,
                limitations: [],
              }),
            30,
          );
          return textResponse("Waiting for the verdict.");
        }
        expect(calls).toBe(5);
        expect(JSON.stringify(prompt)).toContain(
          "Background document_vulnerability completed",
        );
        expect(JSON.stringify(prompt)).toContain("Impact not demonstrated");
        return finalResponse("Claim rejected; report updated.");
      },
    });
    const agent = makeAgent({
      subagentId,
      eventBus: bus,
      activeTools: ["document_vulnerability", "execute_command", "response"],
      responseSchema: z.object({ summary: z.string() }),
    });
    expect(await agent.consume()).toEqual({
      summary: "Claim rejected; report updated.",
    });
    await agent.drained;
    expect(calls).toBe(5);
    expect(updates[0]).toMatchObject({
      toolName: "document_vulnerability",
      status: "running",
      subagentId,
    });
    expect(updates.at(-1)).toMatchObject({
      status: "completed",
      success: false,
    });
    expect(
      readFileSync(
        join(
          agent.session.rootPath,
          ...(subagentId ? ["subagents", subagentId] : []),
          "messages.json",
        ),
        "utf8",
      ),
    ).toContain("Impact not demonstrated");
  });
});
