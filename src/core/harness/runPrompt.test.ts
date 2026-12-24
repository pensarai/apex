import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { LanguageModelV3StreamPart } from "@ai-sdk/provider";
import { simulateReadableStream } from "ai";
import { MockLanguageModelV3 } from "ai/test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const state: { model?: MockLanguageModelV3 } = {};
vi.mock("../ai/utils", async () => ({
  ...(await vi.importActual<typeof import("../ai/utils")>("../ai/utils")),
  getProviderModel: () => state.model,
}));

import { AgentEventBus, type AgentEventMap } from "../eventBus";
import type { SessionInfo } from "../session";
import { InProcessInbox, registerInbox } from "./inProcessInbox";
import { OffensiveSecurityAgent } from "./offensiveSecurityAgent";
import {
  createInProcessSubagentSpawner,
  type SpawnOptions,
} from "./subagentSpawner";
import type { OffensiveSecurityAgentInput } from "./types";

const PARENT = "ses_parent";
let rootPath: string;
let firstUserTurns: string[];
let systems: unknown[];
let unregisterParent: () => void;

function done() {
  return {
    stream: simulateReadableStream<LanguageModelV3StreamPart>({
      chunks: [
        { type: "stream-start", warnings: [] },
        { type: "text-start", id: "t" },
        { type: "text-delta", id: "t", delta: "Done." },
        { type: "text-end", id: "t" },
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

/** The text of the first user message each model call carries, as the provider receives it. */
function recordFirstUserTurn() {
  return new MockLanguageModelV3({
    doStream: async ({ prompt }) => {
      systems.push(prompt.find((m) => m.role === "system")?.content);
      const user = prompt.find((m) => m.role === "user");
      const part = user?.content[0];
      firstUserTurns.push(part?.type === "text" ? part.text : "");
      return done();
    },
  });
}

function session(): SessionInfo {
  for (const dir of ["pocs", "findings", "logs"])
    mkdirSync(join(rootPath, dir), { recursive: true });
  return {
    id: PARENT,
    rootPath,
    targets: ["https://example.com"],
    pocsPath: join(rootPath, "pocs"),
    findingsPath: join(rootPath, "findings"),
    logsPath: join(rootPath, "logs"),
    scratchpadPath: rootPath,
  } as SessionInfo;
}

function prompts(bus: AgentEventBus) {
  const seen: AgentEventMap["run-prompt"][] = [];
  bus.on("run-prompt", (event) => seen.push(event));
  return seen;
}

function child(parentBus: AgentEventBus, subagentId: string): SpawnOptions {
  return {
    spec: {
      type: "agent",
      agent: "recon-worker",
      task: "Map the /admin routes.",
      input: { target: "https://example.com" },
    },
    runtime: { session: session(), model: "claude-haiku-4-5" },
    parentBus,
    parentSessionId: PARENT,
    subagentId,
  };
}

beforeEach(() => {
  rootPath = mkdtempSync(join(tmpdir(), "apex-run-prompt-"));
  firstUserTurns = [];
  systems = [];
  state.model = recordFirstUserTurn();
  unregisterParent = registerInbox(PARENT, new InProcessInbox(() => false));
});

afterEach(() => {
  unregisterParent();
  rmSync(rootPath, { recursive: true, force: true });
});

describe("run-prompt", () => {
  it("announces a fresh root run's first user turn once, as the model receives it", async () => {
    const bus = new AgentEventBus();
    const seen = prompts(bus);
    await new OffensiveSecurityAgent({
      prompt: "Work the target",
      model: "claude-haiku-4-5",
      toolProtocol: "direct",
      activeTools: ["execute_command"],
      session: session(),
      eventBus: bus,
      streamIdFactory: (id) =>
        id.kind === "message"
          ? `message:${id.stepIndex}`
          : id.kind === "text-part"
            ? `text-part:${id.stepIndex}:${id.textPartIndex}`
            : id.kind,
    } as OffensiveSecurityAgentInput<void>).consume();

    expect(seen).toEqual([
      {
        text: "Work the target",
        system: systems[0],
        traceSystem: expect.any(String),
        sessionId: PARENT,
        messageId: "message:-1",
        partId: "text-part:-1:0",
      },
    ]);
    expect(firstUserTurns).toEqual(["Work the target"]);
    expect(systems[0]).toEqual(expect.stringContaining("Workspace"));
    // What the trace records: the system prompt without its run-specific workspace section.
    expect(systems[0]).toEqual(
      expect.stringContaining(seen[0]?.traceSystem ?? "-"),
    );
    expect(seen[0]?.traceSystem).not.toBe(systems[0]);
  });

  it.each([
    ["blocking", "spawn"],
    ["background", "start"],
  ] as const)("announces a %s child's assembled task once, saves it as its first message, and not again when it is continued", async (_, how) => {
    const parentBus = new AgentEventBus();
    const seen = prompts(parentBus);
    const spawner = createInProcessSubagentSpawner();
    const childId = `ses_child_${how}`;
    if (how === "spawn") await spawner.spawn(child(parentBus, childId));
    else await (await spawner.start(child(parentBus, childId))).result;

    expect(seen).toEqual([
      {
        text: firstUserTurns[0],
        system: systems[0],
        traceSystem: expect.any(String),
        subagentId: childId,
        sessionId: childId,
        messageId: expect.any(String),
        partId: expect.any(String),
      },
    ]);
    expect(seen[0]?.text).toContain("Map the /admin routes.");
    const saved = JSON.parse(
      readFileSync(
        join(rootPath, "subagents", childId, "messages.json"),
        "utf8",
      ),
    );
    expect(saved[0]).toEqual({ role: "user", content: seen[0]?.text });

    await spawner.continue(
      PARENT,
      childId,
      {
        id: "msg_next",
        origin: "agent",
        from: { sessionId: PARENT, relation: "parent" },
        text: "Now the /api routes.",
        createdAt: "2026-12-15T00:00:00Z",
      },
      { concurrency: 4 },
    );
    await vi.waitFor(() => expect(firstUserTurns).toHaveLength(2));
    expect(seen).toHaveLength(1);
  });
});
