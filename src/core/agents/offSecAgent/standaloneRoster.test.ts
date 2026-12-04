// Guards standalone Apex: what each agent hands the model (tool roster, tool
// descriptions, system prompt bytes). The snapshot was recorded before the
// connector hook existed; a change here is a prompt or roster change.

import { createHash } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import "zod";

const calls = vi.hoisted(() => [] as Array<Record<string, unknown>>);

vi.mock("../../ai", async (importOriginal) => ({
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
import { SiemTriageAgent } from "../specialized/siemTriage/agent";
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

const sha = (text: string) =>
  createHash("sha256").update(text.replaceAll(root, "<root>")).digest("hex");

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
  return new SiemTriageAgent({
    model: "claude-sonnet-4-5",
    session: session() as never,
    toolProtocol: "direct",
    alert: { provider: "siem", title: "Many failed logins" },
    logSearch: {
      dialect: "test syntax",
      search: async () => ({ events: [], truncated: false }),
    },
    ...overrides,
  });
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
