// Guards standalone Apex: what each agent hands the model (tool roster, tool
// descriptions, system prompt bytes). The snapshot was recorded before the
// connector hook existed; a change here is a prompt or roster change. Also
// covers how the harness adds connector tools when a host passes a provider.

import { createHash } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import "zod";

const calls = vi.hoisted(() => [] as Array<Record<string, unknown>>);

vi.mock("../ai", async (importOriginal) => ({
  ...(await importOriginal<Record<string, unknown>>()),
  streamResponse: (opts: Record<string, unknown>) => {
    calls.push(opts);
    return { fullStream: (async function* () {})() };
  },
}));

vi.mock("./runtimeContext", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./runtimeContext")>();
  return {
    ...actual,
    probeRuntimeFacts: async () => actual.UNKNOWN_FACTS,
    peekSettledRuntimeFacts: () => undefined,
  };
});

import type { ToolSet } from "ai";
import { siemTriageConfig } from "../agents/siem-triage/config";
import type { SiemTriageAgentInput } from "../agents/siem-triage/task";
import { buildConnectorTools, type ConnectorToolProvider } from "../connectors";
import { createAgentFromConfig } from "./agentRunner";
import { OffensiveSecurityAgent } from "./offensiveSecurityAgent";

const root = mkdtempSync(join(tmpdir(), "apex-roster-"));

function session() {
  return {
    id: "ses_roster",
    version: "1",
    targets: ["https://app.example.test"],
    time: { created: 0, updated: 0 },
    rootPath: root,
    logsPath: join(root, "logs"),
    findingsPath: join(root, "findings"),
    scratchpadPath: join(root, "scratchpad"),
    pocsPath: join(root, "pocs"),
  };
}

// The session root and the checkout (bundled wordlist paths) differ by host.
const sha = (text: string) =>
  createHash("sha256")
    .update(
      text.replaceAll(root, "<root>").replaceAll(process.cwd(), "<checkout>"),
    )
    .digest("hex");

/** Awaits async init, then returns what the model would receive. */
async function capture(agent: { streamReady(): Promise<void> }) {
  const before = calls.length;
  await agent.streamReady();
  const call = calls[before] as {
    system: string;
    activeTools: string[];
    tools: ToolSet;
  };
  return {
    activeTools: call.activeTools,
    tools: Object.fromEntries(
      Object.entries(call.tools).map(([name, t]) => [
        name,
        sha(String((t as { description?: string }).description ?? "")),
      ]),
    ),
    system: sha(call.system),
  };
}

const ACTIVE = [
  "execute_command",
  "http_request",
  "read_file",
  "web_search",
  "document_vulnerability",
  "spawn_pentest_agent",
  "ask_user_questions",
];

const ROSTER_CASES: Record<string, () => Record<string, unknown>> = {
  direct: () => ({ toolProtocol: "direct" }),
  plan: () => ({ toolProtocol: "direct", mode: "plan" }),
  codeMode: () => ({ toolProtocol: "schema-code" }),
  approvalGate: () => ({
    toolProtocol: "direct",
    approvalGate: { check: async () => {}, getPendingApprovals: () => [] },
  }),
  extraTools: () => ({
    toolProtocol: "direct",
    activeTools: [...ACTIVE, "custom_lookup"],
    extraTools: {
      custom_lookup: {
        description: "Caller tool",
        inputSchema: { type: "object" },
        execute: async () => "ok",
      },
    },
  }),
};

function makeAgent(overrides: Record<string, unknown>) {
  return new OffensiveSecurityAgent({
    prompt: "Assess the target.",
    model: "claude-sonnet-4-5",
    session: session(),
    target: "https://app.example.test",
    activeTools: ACTIVE,
    ...overrides,
  } as never);
}

function makeSiemAgent(overrides: Record<string, unknown>) {
  const input: SiemTriageAgentInput = {
    model: "claude-sonnet-4-5",
    session: session() as never,
    toolProtocol: "direct",
    alert: { provider: "siem", title: "Many failed logins" },
    logSearch: {
      dialect: "test syntax",
      search: async () => ({ events: [], truncated: false }),
    },
    ...overrides,
  };
  return createAgentFromConfig(siemTriageConfig, input, input);
}

describe("standalone tool roster and prompt bytes", () => {
  for (const [name, overrides] of Object.entries(ROSTER_CASES)) {
    it(`${name} is unchanged`, async () => {
      expect(await capture(makeAgent(overrides()))).toMatchSnapshot();
    });
  }

  it("siem triage is unchanged", async () => {
    expect(await capture(makeSiemAgent({}))).toMatchSnapshot();
  });
});

function connectorProvider(): ConnectorToolProvider & {
  list: ReturnType<typeof vi.fn>;
  invoke: ReturnType<typeof vi.fn>;
} {
  const schema = { type: "object", properties: { query: { type: "string" } } };
  return {
    list: vi.fn(async () => [
      {
        connector: "tickets",
        connectionId: "conn_1",
        name: "search",
        description: "Search tickets.",
        inputSchema: schema,
        readOnly: true,
      },
      {
        connector: "tickets",
        connectionId: "conn_1",
        name: "comment",
        description: "Comment on a ticket.",
        inputSchema: schema,
        readOnly: false,
      },
    ]),
    invoke: vi.fn(async () => ({ output: { hits: 2 } })),
  };
}

const emptyProvider = (): ConnectorToolProvider => ({
  list: async () => [],
  invoke: async () => ({ output: null }),
});

function gate() {
  return { check: vi.fn(async () => {}), getPendingApprovals: () => [] };
}

/** Awaits async init and returns the raw streamResponse arguments. */
async function streamCall(agent: { streamReady(): Promise<void> }) {
  const before = calls.length;
  await agent.streamReady();
  return calls[before] as {
    system: string;
    activeTools: string[];
    tools: ToolSet;
  };
}

async function execute(tools: ToolSet, name: string, input: unknown) {
  const output = await (
    tools[name]?.execute as (i: unknown, o: unknown) => unknown
  )(input, { toolCallId: "call_1", messages: [] });
  if (output && typeof output === "object" && Symbol.asyncIterator in output) {
    let last: unknown;
    for await (const chunk of output as AsyncIterable<unknown>) last = chunk;
    return last;
  }
  return output;
}

describe("connector tools in the harness", () => {
  for (const [name, overrides] of Object.entries(ROSTER_CASES)) {
    it(`${name}: a provider with no tools changes nothing`, async () => {
      expect(
        await capture(
          makeAgent({ ...overrides(), connectorTools: emptyProvider() }),
        ),
      ).toEqual(await capture(makeAgent(overrides())));
    });
  }

  it("siem triage: a provider with no tools changes nothing", async () => {
    expect(
      await capture(makeSiemAgent({ connectorTools: emptyProvider() })),
    ).toEqual(await capture(makeSiemAgent({})));
  });

  for (const [name, overrides] of Object.entries(ROSTER_CASES)) {
    it(`${name}: a provider whose list fails keeps the roster and only adds a notice to the prompt`, async () => {
      const failing: ConnectorToolProvider = {
        list: async () => {
          throw new Error("connection refused");
        },
        invoke: async () => ({ output: null }),
      };
      const withFailing = await streamCall(
        makeAgent({ ...overrides(), connectorTools: failing }),
      );
      const without = await streamCall(makeAgent(overrides()));
      expect(withFailing.activeTools).toEqual(without.activeTools);
      expect(Object.keys(withFailing.tools)).toEqual(
        Object.keys(without.tools),
      );
      const { promptSection } = await buildConnectorTools(failing, {
        reservedNames: new Set(),
        readOnlyOnly: true,
      });
      expect(promptSection).toContain("could not be loaded");
      expect(withFailing.system).toContain(`\n\n${promptSection}\n\n`);
      expect(withFailing.system.replace(`\n\n${promptSection}`, "")).toBe(
        without.system,
      );
    });
  }

  it("lists once, activates the read-only tools and describes them in the prompt", async () => {
    const provider = connectorProvider();
    const call = await streamCall(
      makeAgent({ toolProtocol: "direct", connectorTools: provider }),
    );
    expect(provider.list).toHaveBeenCalledOnce();
    expect(call.activeTools).toEqual([...ACTIVE, "cx_tickets__search"]);
    expect(Object.keys(call.tools)).toContain("cx_tickets__search");
    expect(Object.keys(call.tools)).not.toContain("cx_tickets__comment");
    expect(call.system).toContain(
      "- tickets (connection conn_1): cx_tickets__search",
    );
  });

  it("keeps tools that change the external system only behind an approval gate, outside plan mode", async () => {
    const gated = await streamCall(
      makeAgent({
        toolProtocol: "direct",
        approvalGate: gate(),
        connectorTools: connectorProvider(),
      }),
    );
    expect(gated.activeTools.slice(-2)).toEqual([
      "cx_tickets__search",
      "cx_tickets__comment",
    ]);

    const plan = await streamCall(
      makeAgent({
        toolProtocol: "direct",
        mode: "plan",
        approvalGate: gate(),
        connectorTools: connectorProvider(),
      }),
    );
    expect(plan.activeTools).toContain("cx_tickets__search");
    expect(plan.activeTools).not.toContain("cx_tickets__comment");
  });

  it("runs connector calls through the approval gate, journal and execution context", async () => {
    const provider = connectorProvider();
    const approvalGate = gate();
    const recorder = {
      beforeExecute: vi.fn(async () => ({ kind: "execute" as const })),
      settle: vi.fn(async () => {}),
      unknown: vi.fn(async () => {}),
      flush: vi.fn(async () => {}),
    };
    const context = {
      run: vi.fn(
        async (_call: unknown, run: () => Promise<unknown>) => await run(),
      ),
    };
    const call = await streamCall(
      makeAgent({
        toolProtocol: "direct",
        approvalGate,
        toolExecutionRecorder: recorder,
        toolExecutionContext: context,
        connectorTools: provider,
      }),
    );
    const result = await execute(call.tools, "cx_tickets__comment", {
      query: "x",
    });
    expect(approvalGate.check).toHaveBeenCalledWith(
      "cx_tickets__comment",
      "call_1",
      { query: "x" },
    );
    expect(recorder.beforeExecute).toHaveBeenCalledOnce();
    expect(context.run).toHaveBeenCalledWith(
      {
        toolName: "cx_tickets__comment",
        toolCallId: "call_1",
        input: { query: "x" },
      },
      expect.any(Function),
    );
    expect(provider.invoke).toHaveBeenCalledOnce();
    expect(result).toMatchObject({ untrusted: true, output: { hits: 2 } });
  });

  it("adds the provider's secret values to the run's, for shell output and connector results", async () => {
    const provider = {
      ...connectorProvider(),
      secretValues: ["sk-mcp-0123456"],
      invoke: vi.fn(async () => ({ output: "token sk-mcp-0123456" })),
    };
    const agent = makeAgent({
      toolProtocol: "direct",
      secretValues: ["caller-secret"],
      connectorTools: provider,
    });
    const call = await streamCall(agent);
    expect(
      (agent as unknown as { toolCtx: { secretValues?: string[] } }).toolCtx
        .secretValues,
    ).toEqual(["caller-secret", "sk-mcp-0123456"]);
    expect(
      await execute(call.tools, "cx_tickets__search", { query: "x" }),
    ).toMatchObject({ output: "token [REDACTED]" });
  });

  it("presents connector tools directly in code mode, never inside exec", async () => {
    const call = await streamCall(
      makeAgent({
        toolProtocol: "schema-code",
        nestedTools: [],
        connectorTools: connectorProvider(),
      }),
    );
    expect(call.activeTools).toContain("exec");
    expect(call.activeTools).toContain("cx_tickets__search");
    expect(call.tools.cx_tickets__search?.description).toContain(
      "Search tickets.",
    );
  });

  it("drops a connector tool whose name a caller tool already uses, and keeps the caller's", async () => {
    const callerTool = {
      description: "Caller tool",
      inputSchema: { type: "object" },
      execute: async () => "caller",
    };
    const call = await streamCall(
      makeAgent({
        toolProtocol: "direct",
        extraTools: { cx_tickets__search: callerTool },
        connectorTools: connectorProvider(),
      }),
    );
    expect(call.tools.cx_tickets__search).toBe(callerTool);
    expect(call.activeTools).not.toContain("cx_tickets__search");
  });

  it("requires streamReady before synchronous stream access", () => {
    const agent = makeAgent({
      toolProtocol: "direct",
      connectorTools: connectorProvider(),
    });
    expect(() => agent.streamResult).toThrow("Await streamReady()");
  });

  it("reaches specialized agents, which list only their own tools", async () => {
    const call = await streamCall(
      makeSiemAgent({ connectorTools: connectorProvider() }),
    );
    expect(call.activeTools).toEqual([
      "web_search",
      "response",
      "search_siem_logs",
      "cx_tickets__search",
    ]);
  });
});
