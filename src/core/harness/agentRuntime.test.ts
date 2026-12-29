/** Every execution hook must reach the base agent constructor. */
import { describe, expect, expectTypeOf, it, vi } from "vitest";

const constructorCalls = vi.hoisted(() => [] as Array<Record<string, unknown>>);

vi.mock("./offensiveSecurityAgent", () => ({
  OffensiveSecurityAgent: class {
    constructor(input: Record<string, unknown>) {
      constructorCalls.push(input);
    }
  },
}));

import type { ToolSet } from "ai";
import type { AIModel } from "../ai";
import {
  AgentRuntime,
  assembleAgentHooks,
  type RequiredAgentHooks,
} from "./agentRuntime";
import { defineAgent } from "./defineAgent";
import type { AgentHooks, SpecializedAgentInput } from "./types";

function fakeTool(): ToolSet[string] {
  // biome-ignore lint/suspicious/noExplicitAny: a fake ToolSet entry only ever needs identity for equality checks
  return {} as any;
}

interface FakeOpts extends SpecializedAgentInput {
  objective: string;
}

function buildHooks() {
  return {
    remainingPrimarySteps: vi.fn(() => 1),
    onTurnCandidate: vi.fn(async () => ({ action: "accept" as const })),
    toolExecutionContext: { run: vi.fn() },
    backends: { fs: {}, command: {}, http: {}, browser: {}, inbox: {} },
    subagentSpawner: { spawnMany: vi.fn() },
    languageModelMiddleware: { wrapGenerate: vi.fn() },
    inferenceRecorder: {
      runId: "run_hook",
      beforeDispatch: vi.fn(),
      flush: vi.fn(),
    },
    contextRecorder: { checkpoint: vi.fn(), flush: vi.fn(), latest: vi.fn() },
    toolExecutionRecorder: {
      beforeExecute: vi.fn(),
      settle: vi.fn(),
      unknown: vi.fn(),
      flush: vi.fn(),
    },
    usageRecorder: vi.fn(),
    streamIdFactory: vi.fn(() => "id"),
    smsInbox: { reserve: vi.fn(), list: vi.fn() },
    emailAdapterFor: vi.fn(() => null),
    abortSignal: new AbortController().signal,
    extraTools: { extra_tool: {} },
    connectorTools: { list: vi.fn(), invoke: vi.fn() },
    toolProtocol: "schema-code",
    directTools: ["direct_tool"],
    nestedTools: ["nested_tool"],
    onCodeCellComplete: vi.fn(),
    sandbox: { kind: "fake-sandbox" },
    // biome-ignore lint/suspicious/noExplicitAny: test doubles for opaque host-injected interfaces
  } as unknown as Required<AgentHooks> & Record<string, any>;
}

describe("AgentRuntime — hook forwarding", () => {
  it.each([
    false,
    true,
  ])("forwards a definition's candidate host with the same caller reference: %s", (alsoOnCaller) => {
    constructorCalls.length = 0;
    const onTurnCandidate = vi.fn(async () => ({ action: "accept" as const }));
    const definition = defineAgent<FakeOpts>({
      name: "test-agent",
      role: "utility",
      prompt: () => "Inspect",
      activeTools: () => [],
      onTurnCandidate: () => onTurnCandidate,
    });
    new AgentRuntime(definition, {
      model: "test-model",
      session: {} as never,
      objective: "x",
      ...(alsoOnCaller ? { onTurnCandidate } : {}),
    });
    expect(constructorCalls[0]?.onTurnCandidate).toBe(onTurnCandidate);
  });

  it("rejects competing candidate hosts before constructing the agent and disposes its state", () => {
    constructorCalls.length = 0;
    const dispose = vi.fn();
    const definition = defineAgent<FakeOpts, void, { acquired: true }>({
      name: "test-agent",
      role: "utility",
      prompt: () => "Inspect",
      activeTools: () => [],
      createState: () => ({ acquired: true }),
      dispose,
      onTurnCandidate: () => async () => ({ action: "accept" }),
    });
    expect(
      () =>
        new AgentRuntime(definition, {
          model: "test-model",
          session: {} as never,
          objective: "x",
          onTurnCandidate: async () => ({ action: "accept" }),
        }),
    ).toThrow("cannot bind two turn-candidate hosts");
    expect(constructorCalls).toHaveLength(0);
    expect(dispose).toHaveBeenCalledWith({ acquired: true });
  });

  it("forwards semantic response validation without replacing it with schema repair", () => {
    constructorCalls.length = 0;
    const validate = () => "Investigate the missing impact.";
    const definition = defineAgent<FakeOpts, void>({
      name: "test-agent",
      role: "analyst",
      prompt: () => "Investigate",
      activeTools: () => ["response"],
      validateResponse: () => validate,
    });
    new AgentRuntime(definition, {
      model: "test-model",
      session: {} as never,
      objective: "x",
    });
    expect(constructorCalls[0]?.validateResponse).toBe(validate);
  });
  it("spreads every AgentHooks field from opts into the OffensiveSecurityAgent constructor", () => {
    constructorCalls.length = 0;
    const hooks = buildHooks();

    const opts: FakeOpts = {
      model: "test-model" as AIModel,
      session: {
        rootPath: "/tmp/session",
        targets: [],
        findingsPath: "/tmp/session/findings",
        pocsPath: "/tmp/session/pocs",
        // biome-ignore lint/suspicious/noExplicitAny: minimal SessionInfo stand-in
      } as any,
      objective: "do the thing",
      ...hooks,
    };

    const def = defineAgent<FakeOpts, void>({
      name: "test-agent",
      role: "worker",
      prompt: (o) => o.objective,
      activeTools: () => ["response"],
    });

    new AgentRuntime(def, opts);

    expect(constructorCalls).toHaveLength(1);
    const forwarded = constructorCalls[0]!;

    for (const key of Object.keys(hooks) as (keyof typeof hooks)[]) {
      // extraTools is merged into a fresh object (see the dedicated test
      // below); every other hook is forwarded by reference, unmodified.
      if (key === "extraTools") {
        expect(forwarded[key]).toEqual(hooks[key]);
        continue;
      }
      expect(forwarded[key]).toBe(hooks[key]);
    }
  });

  it("merges a definition's own extraTools with the caller's, rather than replacing them", () => {
    constructorCalls.length = 0;
    const callerTool = fakeTool();
    const opts: FakeOpts = {
      model: "test-model" as AIModel,
      // biome-ignore lint/suspicious/noExplicitAny: minimal SessionInfo stand-in
      session: { rootPath: "/tmp", targets: [] } as any,
      objective: "x",
      extraTools: { caller_tool: callerTool },
    };

    const definitionTool = fakeTool();
    const def = defineAgent<FakeOpts, void>({
      name: "test-agent",
      role: "worker",
      prompt: (o) => o.objective,
      activeTools: () => ["response"],
      extraTools: () => ({ definition_tool: definitionTool }),
    });

    new AgentRuntime(def, opts);

    const forwarded = constructorCalls[0]!;
    expect(forwarded.extraTools).toEqual({
      caller_tool: callerTool,
      definition_tool: definitionTool,
    });
  });

  it("lets an AgentDefinition's stopWhen override the caller's, preserving specialized stop rules", () => {
    constructorCalls.length = 0;
    const callerStopWhen = () => false;
    const opts: FakeOpts = {
      model: "test-model" as AIModel,
      // biome-ignore lint/suspicious/noExplicitAny: minimal SessionInfo stand-in
      session: { rootPath: "/tmp", targets: [] } as any,
      objective: "x",
      stopWhen: callerStopWhen,
    };

    const definitionStopWhen = () => true;
    const def = defineAgent<FakeOpts, void>({
      name: "test-agent",
      role: "worker",
      prompt: (o) => o.objective,
      activeTools: () => ["response"],
      stopWhen: () => definitionStopWhen,
    });

    new AgentRuntime(def, opts);

    expect(constructorCalls[0]!.stopWhen).toBe(definitionStopWhen);
  });

  it("falls back to the caller's stopWhen when the definition declares none", () => {
    constructorCalls.length = 0;
    const callerStopWhen = () => false;
    const opts: FakeOpts = {
      model: "test-model" as AIModel,
      // biome-ignore lint/suspicious/noExplicitAny: minimal SessionInfo stand-in
      session: { rootPath: "/tmp", targets: [] } as any,
      objective: "x",
      stopWhen: callerStopWhen,
    };

    const def = defineAgent<FakeOpts, void>({
      name: "test-agent",
      role: "worker",
      prompt: (o) => o.objective,
      activeTools: () => ["response"],
    });

    new AgentRuntime(def, opts);

    expect(constructorCalls[0]!.stopWhen).toBe(callerStopWhen);
  });

  it("forwards an executed response tool's validated result to the definition resolver", () => {
    constructorCalls.length = 0;
    const opts: FakeOpts = {
      model: "test-model" as AIModel,
      // biome-ignore lint/suspicious/noExplicitAny: minimal SessionInfo stand-in
      session: { rootPath: "/tmp", targets: [] } as any,
      objective: "find a weakness",
    };
    const resolveResult = vi.fn(() => ({ reportedFindings: ["verified"] }));
    const definition = defineAgent<FakeOpts, { reportedFindings: string[] }>({
      name: "test-agent",
      role: "worker",
      prompt: (input) => input.objective,
      activeTools: () => ["response"],
      resolveResult,
    });

    new AgentRuntime(definition, opts);

    const streamResult = { response: Promise.resolve({ messages: [] }) };
    const validatedResponse = { reportedFindings: ["verified"] };
    const forwarded = constructorCalls[0]?.resolveResult;
    if (typeof forwarded !== "function") {
      throw new Error("Missing forwarded result resolver");
    }
    expect(forwarded(streamResult, validatedResponse)).toEqual(
      validatedResponse,
    );
    expect(resolveResult).toHaveBeenCalledWith(
      expect.objectContaining(opts),
      undefined,
      streamResult,
      validatedResponse,
    );
  });
});

describe("AgentRuntime — event bus", () => {
  it("gives createState the bus the agent will use when the caller passes none", () => {
    constructorCalls.length = 0;
    const createState = vi.fn((opts: FakeOpts) => opts.eventBus);
    new AgentRuntime(
      defineAgent<FakeOpts, void, FakeOpts["eventBus"]>({
        name: "test-agent",
        role: "worker",
        createState,
        prompt: () => "Investigate",
        activeTools: () => [],
      }),
      { model: "test-model", session: {} as never, objective: "x" },
    );
    const bus = createState.mock.results[0]?.value;
    expect(bus).toBeDefined();
    expect(constructorCalls[0]?.eventBus).toBe(bus);
  });
});

describe("assembleAgentHooks — compile-time completeness", () => {
  it("returns every AgentHooks field at runtime", () => {
    const hooks = buildHooks();
    const assembled = assembleAgentHooks(hooks);

    expect(Object.keys(assembled).sort()).toEqual(
      [
        "backends",
        "subagentSpawner",
        "languageModelMiddleware",
        "inferenceRecorder",
        "contextRecorder",
        "toolExecutionRecorder",
        "toolExecutionContext",
        "usageRecorder",
        "streamIdFactory",
        "smsInbox",
        "emailAdapterFor",
        "abortSignal",
        "extraTools",
        "connectorTools",
        "toolProtocol",
        "directTools",
        "nestedTools",
        "onCodeCellComplete",
        "taskStore",
        "onTurnCandidate",
        "remainingPrimarySteps",
        "sandbox",
        "findingPolicy",
        "callbacks",
      ].sort(),
    );
  });

  it("type-checks: omitting a hook from the RequiredAgentHooks literal is a compile error", () => {
    // A complete literal type-checks.
    const complete: RequiredAgentHooks = {
      backends: undefined,
      subagentSpawner: undefined,
      languageModelMiddleware: undefined,
      inferenceRecorder: undefined,
      contextRecorder: undefined,
      toolExecutionRecorder: undefined,
      toolExecutionContext: undefined,
      usageRecorder: undefined,
      streamIdFactory: undefined,
      smsInbox: undefined,
      emailAdapterFor: undefined,
      callbacks: undefined,
      abortSignal: undefined,
      extraTools: undefined,
      connectorTools: undefined,
      sandbox: undefined,
      findingPolicy: undefined,
      toolProtocol: undefined,
      directTools: undefined,
      nestedTools: undefined,
      onCodeCellComplete: undefined,
      taskStore: undefined,
      onTurnCandidate: undefined,
      remainingPrimarySteps: undefined,
    };
    expectTypeOf(complete).toEqualTypeOf<RequiredAgentHooks>();

    // @ts-expect-error — RequiredAgentHooks.sandbox is a required key even
    // though its value may be `undefined`; omitting the key entirely (not
    // just its value) is what a hand-copied field list used to get wrong.
    const missingSandbox: RequiredAgentHooks = {
      backends: undefined,
      subagentSpawner: undefined,
      languageModelMiddleware: undefined,
      inferenceRecorder: undefined,
      contextRecorder: undefined,
      toolExecutionRecorder: undefined,
      toolExecutionContext: undefined,
      usageRecorder: undefined,
      streamIdFactory: undefined,
      smsInbox: undefined,
      emailAdapterFor: undefined,
      abortSignal: undefined,
      extraTools: undefined,
      toolProtocol: undefined,
      directTools: undefined,
      nestedTools: undefined,
      onCodeCellComplete: undefined,
      taskStore: undefined,
      onTurnCandidate: undefined,
      remainingPrimarySteps: undefined,
    };
    expect(missingSandbox).toBeDefined();
  });
});
