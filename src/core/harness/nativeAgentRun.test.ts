import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { LanguageModelV3StreamPart } from "@ai-sdk/provider";
import { simulateReadableStream, streamText, tool } from "ai";
import { MockLanguageModelV3 } from "ai/test";
import { afterEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";
import type { streamResponse } from "../ai";
import { AgentEventBus } from "../eventBus";
import type { Names, NativeAgentConfig } from "../registry/agentConfig";
import type { SessionInfo } from "../session";
import { PentestReportedError } from "../tools/reportError";
import { AgentRuntime } from "./agentRuntime";
import { nativeAgentDefinition } from "./agentSpawn";
import { RepeatedToolFailureError } from "./repeatedToolFailures";

const observed = vi.hoisted(() => ({
  model: undefined as MockLanguageModelV3 | undefined,
  activeTools: undefined as string[] | undefined,
}));
vi.mock("../ai", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../ai")>();
  return {
    ...actual,
    streamResponse: (request: Parameters<typeof streamResponse>[0]) => {
      if (!observed.model) throw new Error("Missing fixture model");
      observed.activeTools = request.activeTools;
      return streamText({
        model: observed.model,
        tools: request.tools,
        activeTools: request.activeTools,
        stopWhen: request.stopWhen,
        prompt: request.prompt ?? "",
      });
    },
  };
});

const roots: string[] = [];
afterEach(() => {
  for (const root of roots.splice(0))
    rmSync(root, { recursive: true, force: true });
  observed.model = undefined;
  observed.activeTools = undefined;
});

type Call = { toolName: string; input: unknown };

function modelFor(turns: Call[][]) {
  let calls = 0;
  observed.model = new MockLanguageModelV3({
    doStream: async () => {
      const turn = turns[calls++];
      if (!turn) throw new Error("Unexpected fixture model turn");
      return {
        stream: simulateReadableStream<LanguageModelV3StreamPart>({
          chunks: [
            { type: "stream-start", warnings: [] },
            ...turn.map((call, index) => ({
              type: "tool-call" as const,
              toolCallId: `call-${calls}-${index}`,
              toolName: call.toolName,
              input: JSON.stringify(call.input),
            })),
            {
              type: "finish",
              finishReason: { unified: "tool-calls", raw: "tool_calls" },
              usage: {
                inputTokens: {
                  total: 1,
                  noCache: 1,
                  cacheRead: 0,
                  cacheWrite: 0,
                },
                outputTokens: { total: 1, text: 1, reasoning: 0 },
              },
            },
          ],
        }),
      };
    },
  });
}

function session(): SessionInfo {
  const root = mkdtempSync(join(tmpdir(), "native-agent-run-"));
  roots.push(root);
  return {
    id: "ses_native",
    version: "1.0.0",
    rootPath: root,
    targets: ["https://app.example.test"],
    time: { created: 1, updated: 1 },
    logsPath: join(root, "logs"),
    findingsPath: join(root, "findings"),
    scratchpadPath: join(root, "scratchpad"),
    pocsPath: join(root, "pocs"),
  };
}

const output = z.object({ verdict: z.string() });

function run(config: NativeAgentConfig<Names>) {
  return new AgentRuntime(
    nativeAgentDefinition(
      config,
      { target: "https://app.example.test" },
      "Test it.",
    ),
    {
      session: session(),
      model: "fixture-model",
      toolProtocol: "direct",
      eventBus: new AgentEventBus(),
      subagentId: "ses_child",
    },
  ).consume();
}

const fakeDocument = tool({
  description: "Saves a finding",
  inputSchema: z.object({ title: z.string() }),
  execute: async ({ title }) => ({
    success: true,
    filepath: `/session/findings/2026-12-08-${title}.md`,
    finding: {
      title,
      judge: { findingType: "vulnerability" },
    },
  }),
});

describe("running a native config", () => {
  it("answers through the response tool and resolves with the findings it documented", async () => {
    modelFor([
      [{ toolName: "document_vulnerability", input: { title: "sqli" } }],
      [{ toolName: "response", input: { result: { verdict: "vulnerable" } } }],
    ]);
    const result = await run({
      name: "worker",
      description: "Tests one objective.",
      prompt: { system: "You test." },
      input: z.object({ target: z.string() }),
      tools: [],
      skills: [],
      limits: { steps: 5 },
      output,
      hooks: {
        extraTools: () => ({ tools: { document_vulnerability: fakeDocument } }),
        resolveResult: (_input, answer, _stream, run) => ({
          verdict: (answer as { verdict: string }).verdict,
          findingIds: run?.documentedFindingIds(),
        }),
      },
    });
    expect(result).toEqual({
      verdict: "vulnerable",
      findingIds: ["2026-12-08-sqli"],
    });
    expect(observed.activeTools).toEqual([
      "response",
      "report_error",
      "document_vulnerability",
    ]);
  });

  it("returns the validated answer when the config has no resolveResult", async () => {
    modelFor([
      [{ toolName: "response", input: { result: { verdict: "clean" } } }],
    ]);
    const result = await run({
      name: "worker",
      description: "Tests one objective.",
      prompt: { system: "You test." },
      input: z.object({ target: z.string() }),
      tools: [],
      skills: [],
      limits: { steps: 5 },
      output,
    });
    expect(result).toEqual({ verdict: "clean" });
  });

  it("ends the run as a failure when the model calls report_error", async () => {
    modelFor([
      [
        {
          toolName: "report_error",
          input: {
            reason: "target_unreachable",
            message: "Connection refused",
          },
        },
      ],
    ]);
    const resolveResult = vi.fn();
    const failure = run({
      name: "worker",
      description: "Tests one objective.",
      prompt: { system: "You test." },
      input: z.object({ target: z.string() }),
      tools: [],
      skills: [],
      limits: { steps: 5 },
      output,
      hooks: { resolveResult },
    });
    await expect(failure).rejects.toBeInstanceOf(PentestReportedError);
    await expect(failure).rejects.toThrow("Connection refused");
    expect(resolveResult).not.toHaveBeenCalled();
  });
});

describe("a run stuck on one failing tool call", () => {
  const PI_ERROR = "Unknown prompt injection id: pi.missing";
  const flaky = tool({
    description: "Sends a request",
    inputSchema: z.object({ ok: z.boolean(), url: z.string().optional() }),
    execute: async ({ ok }) =>
      ok ? { success: true } : { success: false, error: PI_ERROR },
  });
  const worker = (
    overrides: Partial<NativeAgentConfig<Names>> = {},
  ): NativeAgentConfig<Names> => ({
    name: "worker",
    description: "Tests one objective.",
    prompt: { system: "You test." },
    input: z.object({ target: z.string() }),
    tools: [],
    skills: [],
    limits: { steps: 50, repeatedToolFailures: 3 },
    hooks: { extraTools: () => ({ tools: { send: flaky } }) },
    ...overrides,
  });
  const fail = { toolName: "send", input: { ok: false } };
  const pass = { toolName: "send", input: { ok: true } };

  it("stops after the limit instead of looping and fails naming the error", async () => {
    // The fixture throws on a turn past the second, so a run that kept going fails differently.
    modelFor([[fail, fail], [fail]]);
    const failure = run(worker());
    await expect(failure).rejects.toBeInstanceOf(RepeatedToolFailureError);
    await expect(failure).rejects.toThrow(
      `Stopped after 3 consecutive send calls failed with: ${PI_ERROR}`,
    );
  });

  it("keeps running while each failing call has different arguments", async () => {
    const failAt = (url: string) => ({
      toolName: "send",
      input: { ok: false, url },
    });
    modelFor([
      [failAt("https://a.test/1"), failAt("https://a.test/2")],
      [failAt("https://a.test/3")],
      [failAt("https://a.test/4")],
      [],
    ]);
    await expect(run(worker())).resolves.toBeUndefined();
  });

  it("keeps running while calls between the failures succeed", async () => {
    modelFor([[fail, fail], [pass], [fail, fail], []]);
    await expect(run(worker())).resolves.toBeUndefined();
  });
});

describe("finding attribution on the caller's bus", () => {
  const worker = (
    hooks: NativeAgentConfig<Names>["hooks"] = {},
  ): NativeAgentConfig<Names> => ({
    name: "worker",
    description: "Tests one objective.",
    prompt: { system: "You test." },
    input: z.object({ target: z.string() }),
    tools: [],
    skills: [],
    limits: { steps: 5 },
    output,
    hooks,
  });

  function watch(bus: AgentEventBus) {
    const on = vi.spyOn(bus, "on");
    const off = vi.spyOn(bus, "off");
    return () => {
      const tracker = on.mock.calls.find(([event]) => event === "tool-result");
      expect(tracker).toBeDefined();
      expect(off).toHaveBeenCalledWith("tool-result", tracker?.[1]);
    };
  }

  function start(config: NativeAgentConfig<Names>, bus: AgentEventBus) {
    return new AgentRuntime(
      nativeAgentDefinition(
        config,
        { target: "https://app.example.test" },
        "Test it.",
      ),
      {
        session: session(),
        model: "fixture-model",
        toolProtocol: "direct",
        eventBus: bus,
        subagentId: "ses_child",
      },
    );
  }

  it("stops listening when the run fails before it answers", async () => {
    modelFor([]);
    const bus = new AgentEventBus();
    const detached = watch(bus);
    await expect(start(worker(), bus).consume()).rejects.toThrow();
    detached();
  });

  it("stops listening when setup throws", () => {
    const bus = new AgentEventBus();
    const detached = watch(bus);
    expect(() =>
      start(
        worker({
          setup: () => {
            throw new Error("setup failed");
          },
        }),
        bus,
      ),
    ).toThrow("setup failed");
    detached();
  });
});
