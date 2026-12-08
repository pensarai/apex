import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const constructorCalls = vi.hoisted(() => [] as Array<Record<string, unknown>>);

vi.mock("../../harness/offensiveSecurityAgent", () => ({
  OffensiveSecurityAgent: class {
    constructor(input: Record<string, unknown>) {
      constructorCalls.push(input);
    }
  },
}));

import { nativeClassDefinition } from "../../harness/agentSpawn";
import {
  type BenchmarkComparisonConfigInput,
  benchmarkComparisonConfig,
} from "../benchmark-comparison/config";
import {
  BenchmarkComparisonAgent,
  type BenchmarkComparisonAgentInput,
  type BenchmarkComparisonResult,
} from "./benchmarkComparisonAgent";

function built(opts: BenchmarkComparisonAgentInput) {
  const definition = nativeClassDefinition<
    BenchmarkComparisonAgentInput,
    BenchmarkComparisonConfigInput,
    BenchmarkComparisonResult
  >(benchmarkComparisonConfig, opts);
  return { definition, state: definition.createState?.(opts) };
}

let repoPath: string;
let sessionRootPath: string;

beforeEach(() => {
  repoPath = mkdtempSync(join(tmpdir(), "benchmark-repo-"));
  sessionRootPath = mkdtempSync(join(tmpdir(), "benchmark-session-"));
  mkdirSync(join(repoPath, "expected_results"), { recursive: true });
  writeFileSync(
    join(repoPath, "expected_results", "expected.json"),
    JSON.stringify({ title: "SQL Injection", severity: "HIGH" }),
  );
});

afterEach(() => {
  rmSync(repoPath, { recursive: true, force: true });
  rmSync(sessionRootPath, { recursive: true, force: true });
});

function makeOpts(): BenchmarkComparisonAgentInput {
  return {
    model: "test-model",
    // biome-ignore lint/suspicious/noExplicitAny: minimal SessionInfo stand-in
    session: { rootPath: sessionRootPath, targets: [] } as any,
    repoPath,
  };
}

describe("benchmark comparison config — golden prompt/toolset", () => {
  it("exposes only the single comparison-results tool", () => {
    const opts = makeOpts();
    const { definition, state } = built(opts);
    expect(definition.activeTools(opts, state)).toEqual([
      "provide_comparison_results",
    ]);
    expect(definition.responseSchema?.(opts, state)).toBeUndefined();
    expect(definition.extraTools?.(opts, state)).toBeUndefined();
  });

  it("includes the expected findings loaded from repoPath in the prompt", () => {
    const opts = makeOpts();
    const { definition, state } = built(opts);
    const prompt = definition.prompt(opts, state);

    expect(prompt).toContain("SQL Injection");
    expect(prompt).toContain("Expected Findings");
    expect(prompt).toContain("Actual Findings");
  });

  it("stops on the comparison tool call or at 10000 steps", () => {
    const opts = makeOpts();
    const { definition, state } = built(opts);
    const stops = [definition.stopWhen?.(opts, state)].flat();
    const stopped = (steps: unknown[]) =>
      stops.some((stop) => stop?.({ steps: steps as never }));
    const idle = { toolCalls: [] };
    const compared = {
      toolCalls: [{ toolName: "provide_comparison_results" }],
    };
    expect(stopped([idle, idle])).toBe(false);
    expect(stopped([idle, compared])).toBe(true);
    expect(stopped(Array.from({ length: 10000 }, () => idle))).toBe(true);
  });

  it("reads the comparison results the tool wrote into the session", async () => {
    const opts = makeOpts();
    const { definition, state } = built(opts);
    const resolve = () =>
      definition.resolveResult?.(opts, state, {} as never, undefined);
    expect(await resolve()).toEqual({
      comparison: null,
      resultsPath: join(sessionRootPath, "comparison-results.json"),
    });
    writeFileSync(
      join(sessionRootPath, "comparison-results.json"),
      JSON.stringify({ score: 1 }),
    );
    expect(await resolve()).toMatchObject({ comparison: { score: 1 } });
  });
});

describe("BenchmarkComparisonAgent hook forwarding", () => {
  it("forwards shared execution hooks to the underlying agent", () => {
    constructorCalls.length = 0;

    const backends = { fs: {}, command: {}, http: {}, browser: {}, inbox: {} };
    const subagentSpawner = { spawnMany: vi.fn() };
    const languageModelMiddleware = { wrapGenerate: vi.fn() };
    const usageRecorder = vi.fn();
    const streamIdFactory = vi.fn(() => "id");
    const smsInbox = { reserve: vi.fn(), list: vi.fn() };
    const emailAdapterFor = vi.fn(() => null);
    const sandbox = { kind: "fake-sandbox" };
    const extraTools = { extra_tool: {} };

    new BenchmarkComparisonAgent({
      ...makeOpts(),
      // biome-ignore lint/suspicious/noExplicitAny: fake ToolBackends stand-in
      backends: backends as any,
      // biome-ignore lint/suspicious/noExplicitAny: fake SubagentSpawner stand-in
      subagentSpawner: subagentSpawner as any,
      // biome-ignore lint/suspicious/noExplicitAny: fake LanguageModelMiddleware stand-in
      languageModelMiddleware: languageModelMiddleware as any,
      usageRecorder,
      streamIdFactory,
      smsInbox,
      emailAdapterFor,
      // biome-ignore lint/suspicious/noExplicitAny: fake UnifiedSandbox stand-in
      sandbox: sandbox as any,
      // biome-ignore lint/suspicious/noExplicitAny: fake ToolSet stand-in
      extraTools: extraTools as any,
    });

    expect(constructorCalls).toHaveLength(1);
    const forwarded = constructorCalls[0]!;
    expect(forwarded.backends).toBe(backends);
    expect(forwarded.subagentSpawner).toBe(subagentSpawner);
    expect(forwarded.languageModelMiddleware).toBe(languageModelMiddleware);
    expect(forwarded.usageRecorder).toBe(usageRecorder);
    expect(forwarded.streamIdFactory).toBe(streamIdFactory);
    expect(forwarded.smsInbox).toBe(smsInbox);
    expect(forwarded.emailAdapterFor).toBe(emailAdapterFor);
    expect(forwarded.sandbox).toBe(sandbox);
    expect(forwarded.extraTools).toEqual(extraTools);
  });
});
