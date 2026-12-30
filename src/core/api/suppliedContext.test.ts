import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { streamText } from "ai";
import { MockLanguageModelV3 } from "ai/test";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  type PentestAgentInput,
  selectedTargetsSection,
} from "../agents/pentest/core";
import type { streamResponse } from "../ai";
import { AgentEventBus, type AgentEventMap } from "../eventBus";
import { inboxFor } from "../harness/inProcessInbox";
import type { SubagentSpawner } from "../harness/subagentSpawner";
import {
  type SuppliedContext,
  suppliedContextSection,
} from "../harness/suppliedContext";
import type { TraceRecord } from "../harness/trace";
import type { SessionInfo } from "../session";
import { startPentestLead } from "./pentestLead";
import { startTargetedPentestAgent } from "./targetedPentest";

const observed = vi.hoisted(() => ({
  system: undefined as string | undefined,
  task: undefined as string | undefined,
}));
vi.mock("../ai", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../ai")>();
  return {
    ...actual,
    streamResponse: (request: Parameters<typeof streamResponse>[0]) => {
      observed.system = request.system;
      observed.task =
        typeof request.prompt === "string" ? request.prompt : undefined;
      if (request.system) request.onSystemPromptPrepared?.(request.system);
      // The prompts are all this suite reads; the run then fails on its first turn.
      return streamText({
        model: new MockLanguageModelV3({
          doStream: async () => {
            throw new Error("fixture stops after the prompt");
          },
        }),
        prompt: "",
      });
    },
  };
});

const roots: string[] = [];
afterEach(() => {
  for (const root of roots.splice(0))
    rmSync(root, { recursive: true, force: true });
  observed.system = undefined;
  observed.task = undefined;
});

function session(): SessionInfo {
  const root = mkdtempSync(join(tmpdir(), "supplied-context-"));
  roots.push(root);
  return {
    id: "ses_supplied",
    version: "1",
    rootPath: root,
    targets: ["https://app.example.test", "https://api.example.test"],
    time: { created: 1, updated: 1 },
    logsPath: join(root, "logs"),
    findingsPath: join(root, "findings"),
    scratchpadPath: join(root, "scratchpad"),
    pocsPath: join(root, "pocs"),
    config: {},
  };
}

const SCOPE: NonNullable<PentestAgentInput["assessmentScope"]> = {
  targets: [
    {
      id: "app",
      url: "https://app.example.test",
      objectives: ["Test login for credential stuffing", "Test search for XSS"],
    },
    {
      id: "api",
      url: "https://api.example.test/v1",
      objectives: ["Test order lookup for IDOR"],
    },
  ],
};

const SUPPLIED: SuppliedContext = {
  status: "supplied",
  revision: "rev-synthetic-42",
  sections: [
    { title: "System summary", body: "MARKER-SUMMARY-91" },
    { title: "Trigger guidance", body: "MARKER-TRIGGER-17" },
    { title: "Operational guidance", body: "MARKER-OPS-63" },
  ],
};

const noSpawns: SubagentSpawner = {
  spawn: async () => {
    throw new Error("no spawns expected");
  },
  spawnMany: async () => [],
  start: vi.fn(),
  liveChildren: () => [],
};

const LEAD_OBJECTIVES = `## Objectives
Target app (https://app.example.test):
- objectiveIndex 0: Test login for credential stuffing
- objectiveIndex 1: Test search for XSS

Target api (https://api.example.test/v1):
- objectiveIndex 0: Test order lookup for IDOR
`;

// The standard lead lists the scope in its task, the fallback lead in its system prompt.
const PATHS = [
  [
    "the standard lead",
    startPentestLead,
    { message: "task", text: LEAD_OBJECTIVES },
  ],
  [
    "the fallback lead",
    startTargetedPentestAgent,
    { message: "system", text: selectedTargetsSection(SCOPE) },
  ],
] as const;

async function render(
  start: (typeof PATHS)[number][1],
  suppliedContext?: SuppliedContext,
  runSession: SessionInfo = session(),
) {
  const eventBus = new AgentEventBus();
  const prompts: AgentEventMap["run-prompt"][] = [];
  eventBus.on("run-prompt", (event) => prompts.push(event));
  const handle = start({
    target: "https://app.example.test",
    objectives: [],
    assessmentScope: SCOPE,
    model: "fixture-model",
    toolProtocol: "direct",
    session: runSession,
    eventBus,
    subagentSpawner: noSpawns,
    suppliedContext,
  });
  await handle.result.catch(() => {});
  await handle.drained;
  if (!observed.system || observed.task === undefined)
    throw new Error("The run sent no prompt");
  return { system: observed.system, task: observed.task, prompts };
}

describe.each(PATHS)("supplied context on %s", (_name, start, scope) => {
  it("renders the markers once in the system prompt and leaves the task, targets and objectives unchanged", async () => {
    const shared = session();
    const without = await render(start, undefined, shared);
    const withContext = await render(start, SUPPLIED, shared);

    const section = suppliedContextSection(SUPPLIED);
    expect(withContext.system.split(section)).toHaveLength(2);
    for (const marker of [
      "rev-synthetic-42",
      "MARKER-SUMMARY-91",
      "MARKER-TRIGGER-17",
      "MARKER-OPS-63",
    ]) {
      expect(withContext.system.split(marker)).toHaveLength(2);
      expect(withContext.task).not.toContain(marker);
    }
    expect(withContext.task).toBe(without.task);
    expect(withContext.system.replace(`\n\n${section}`, "")).toBe(
      without.system,
    );
    expect(without.system).not.toContain("Supplied run context");

    // Allowed targets and objectiveIndex numbering are the scope's, in its order.
    expect(withContext[scope.message].split(scope.text)).toHaveLength(2);

    expect(without.prompts[0]?.suppliedContext).toBeUndefined();
    expect(withContext.prompts[0]?.suppliedContext).toEqual({
      status: "supplied",
      revision: "rev-synthetic-42",
      sections: 3,
    });
  });

  it("renders an explicit state when the caller has no context to give", async () => {
    const omitted = await render(start, { status: "omitted" });
    expect(omitted.system).toContain(
      suppliedContextSection({ status: "omitted" }),
    );
    expect(omitted.prompts[0]?.suppliedContext).toEqual({
      status: "omitted",
      sections: 0,
    });

    const unavailable = await render(start, {
      status: "unavailable",
      revision: "rev-synthetic-43",
    });
    expect(unavailable.system).toContain(
      suppliedContextSection({
        status: "unavailable",
        revision: "rev-synthetic-43",
      }),
    );
    expect(unavailable.prompts[0]?.suppliedContext).toEqual({
      status: "unavailable",
      revision: "rev-synthetic-43",
      sections: 0,
    });
  });

  it("refuses malformed context before the run registers anything", () => {
    const rejected = { ...session(), id: "ses_rejected" };
    expect(() =>
      start({
        target: "https://app.example.test",
        objectives: ["x"],
        model: "fixture-model",
        session: rejected,
        suppliedContext: {
          status: "supplied",
          revision: "has spaces",
          sections: [{ title: "t", body: "b" }],
        },
      }),
    ).toThrow("Invalid supplied context");
    expect(inboxFor(rejected.id)).toBeUndefined();
  });

  it.each([
    ["null", null],
    ["false", false],
    ["zero", 0],
    ["an empty string", ""],
  ])("refuses %s instead of treating it as no context", (_label, value) => {
    const rejected = { ...session(), id: "ses_rejected_falsy" };
    expect(() =>
      start({
        target: "https://app.example.test",
        objectives: ["x"],
        model: "fixture-model",
        session: rejected,
        suppliedContext: value as never,
      }),
    ).toThrow("Invalid supplied context");
    expect(inboxFor(rejected.id)).toBeUndefined();
  });

  describe("the diagnostic trace", () => {
    const MARKERS = [
      "rev-synthetic-42",
      "MARKER-SUMMARY-91",
      "MARKER-TRIGGER-17",
      "MARKER-OPS-63",
    ];

    async function traceInit(
      runSession: SessionInfo,
      continuation?: { systemPrompt: string; traceSystemPrompt?: string },
    ) {
      const eventBus = new AgentEventBus();
      const prompts: AgentEventMap["run-prompt"][] = [];
      const emitted: TraceRecord[] = [];
      eventBus.on("run-prompt", (event) => prompts.push(event));
      eventBus.on("trace-record", (event) => emitted.push(event.record));
      const handle = start({
        target: "https://app.example.test",
        objectives: [],
        assessmentScope: SCOPE,
        model: "fixture-model",
        toolProtocol: "direct",
        session: runSession,
        eventBus,
        subagentSpawner: noSpawns,
        suppliedContext: SUPPLIED,
        ...(continuation && {
          ...continuation,
          messages: [{ role: "user" as const, content: "Continue." }],
        }),
      });
      await handle.result.catch(() => {});
      await handle.drained;
      const written = readFileSync(
        join(runSession.rootPath, "trace.jsonl"),
        "utf-8",
      )
        .split("\n")
        .filter(Boolean)
        .map((line) => JSON.parse(line) as TraceRecord)
        .filter((record) => record.type === "init");
      const fromEvent = emitted.filter((record) => record.type === "init");
      expect(fromEvent).toHaveLength(1);
      expect(written).toEqual(fromEvent);
      const init = fromEvent[0];
      if (init?.type !== "init") throw new Error("No init record");
      return { init, prompts, sent: observed.system };
    }

    function expectNoMarkers(init: { systemPrompt?: string }) {
      expect(init.systemPrompt).toBeDefined();
      for (const marker of MARKERS)
        expect(init.systemPrompt).not.toContain(marker);
    }

    it("keeps supplied context out of the trace and its hash on fresh and continued runs", async () => {
      const fresh = await traceInit(session());
      expectNoMarkers(fresh.init);
      const firstPrompt = fresh.prompts[0];
      if (!firstPrompt?.traceSystem) throw new Error("No trace system");
      expect(firstPrompt.traceSystem).toBe(fresh.init.systemPrompt);
      expect(firstPrompt.system).toContain("MARKER-SUMMARY-91");

      // Continued with what the first run emitted: the same trace prompt and hash.
      const continued = await traceInit(session(), {
        systemPrompt: firstPrompt.system,
        traceSystemPrompt: firstPrompt.traceSystem,
      });
      expect(continued.sent).toBe(firstPrompt.system);
      expectNoMarkers(continued.init);
      expect(continued.init.systemPrompt).toBe(fresh.init.systemPrompt);
      expect(continued.init.systemPromptHash).toBe(fresh.init.systemPromptHash);

      // Continued from a saved prompt alone: the trace is rebuilt, never the saved prompt.
      const savedOnly = await traceInit(session(), {
        systemPrompt: firstPrompt.system,
      });
      expect(savedOnly.sent).toBe(firstPrompt.system);
      expectNoMarkers(savedOnly.init);
    });
  });
});
