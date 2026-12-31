import { tool } from "ai";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import { CanonicalCapabilityInvoker } from "../code-mode/capabilityInvoker";
import { AgentEventBus, type AgentEventMap } from "../eventBus";
import {
  documentedFindingId,
  recordedFindingTitles,
  trackDocumentedFindings,
  trackSpawnedAgents,
} from "./findingAttribution";
import { RECORDED_EVENT_NAMES, type RecordedEvent } from "./recordedEvents";
import { trackToolCalls } from "./toolCallLog";

function result(toolCallId: string, result: unknown, subagentId?: string) {
  return {
    toolCallId,
    toolName: "document_vulnerability",
    result,
    ...(subagentId ? { subagentId } : {}),
  };
}

describe("documentedFindingId", () => {
  it("reads the finding's file name from a successful save", () => {
    expect(
      documentedFindingId({
        success: true,
        filepath: "/s/findings/2026-12-08-sqli-on-login.md",
        finding: {
          title: "SQL injection on login",
          judge: { findingType: "vulnerability" },
        },
      }),
    ).toBe("2026-12-08-sqli-on-login");
    expect(
      documentedFindingId({
        success: true,
        filepath: "C:\\s\\findings\\2026-12-08-idor.md",
        finding: {
          title: "IDOR",
          judge: { findingType: "vulnerability" },
        },
      }),
    ).toBe("2026-12-08-idor");
  });

  it("ignores informational and expected-behavior notes", () => {
    for (const findingType of ["informational", "expected-behavior"]) {
      expect(
        documentedFindingId({
          success: true,
          filepath: "/s/informational/2026-12-08-note.md",
          finding: { title: "Note", judge: { findingType } },
        }),
      ).toBeUndefined();
    }
    expect(
      documentedFindingId({
        success: true,
        filepath: "/s/findings/2026-12-08-note.md",
      }),
    ).toBeUndefined();
  });

  it("ignores failed saves and other shapes", () => {
    expect(
      documentedFindingId({ success: false, error: "duplicate" }),
    ).toBeUndefined();
    expect(
      documentedFindingId({ type: "error-text", value: "x" }),
    ).toBeUndefined();
    expect(documentedFindingId("Finding documented")).toBeUndefined();
  });
});

describe("trackDocumentedFindings", () => {
  it("records the agent's own successful saves once each, skipping its children's", () => {
    const bus = new AgentEventBus();
    const findings = trackDocumentedFindings(bus, "ses_child");
    const saved = {
      success: true,
      filepath: "/s/findings/2026-12-08-a.md",
      finding: {
        title: "A",
        judge: { findingType: "vulnerability" },
      },
    };
    bus.emit("tool-result", result("1", saved, "ses_child"));
    bus.emit("tool-result", result("2", saved, "ses_child"));
    bus.emit("tool-result", result("3", { success: false }, "ses_child"));
    bus.emit(
      "tool-result",
      result(
        "4",
        {
          success: true,
          filepath: "/s/findings/2026-12-08-b.md",
          finding: {
            title: "B",
            judge: { findingType: "vulnerability" },
          },
        },
        "ses_grandchild",
      ),
    );
    bus.emit(
      "tool-result",
      result(
        "informational",
        {
          success: true,
          filepath: "/s/informational/2026-12-08-note.md",
          finding: {
            title: "Informational note",
            judge: { findingType: "informational" },
          },
        },
        "ses_child",
      ),
    );
    bus.emit("tool-result", {
      toolCallId: "5",
      toolName: "http_request",
      result: { success: true, filepath: "/s/findings/not-a-finding.md" },
      subagentId: "ses_child",
    });
    expect(findings.ids).toEqual(["2026-12-08-a"]);

    findings.dispose();
    bus.emit(
      "tool-result",
      result(
        "6",
        {
          success: true,
          filepath: "/s/findings/2026-12-08-c.md",
          finding: {
            title: "C",
            judge: { findingType: "vulnerability" },
          },
        },
        "ses_child",
      ),
    );
    expect(findings.ids).toEqual(["2026-12-08-a"]);
  });

  it("records saves made from a code-mode cell", async () => {
    const bus = new AgentEventBus();
    const findings = trackDocumentedFindings(bus, "ses_child");
    const invoker = new CanonicalCapabilityInvoker({
      tools: {
        document_vulnerability: tool({
          inputSchema: z.object({ title: z.string() }),
          execute: async ({ title }) => ({
            success: true,
            filepath: `/s/findings/2026-12-08-${title}.md`,
            finding: {
              title,
              judge: { findingType: "vulnerability" },
            },
          }),
        }),
      },
      allowedTools: ["document_vulnerability"],
      eventBus: bus,
      sessionId: "ses_parent",
      subagentId: "ses_child",
      getMessageId: () => "msg",
    });
    await invoker.invoke(
      "document_vulnerability",
      { title: "xss" },
      { parentToolCallId: "exec_1", messages: [] },
    );
    expect(findings.ids).toEqual(["2026-12-08-xss"]);
  });
});

describe("trackSpawnedAgents", () => {
  const saved = (name: string) => ({
    success: true,
    filepath: `/s/findings/${name}.json`,
    finding: {
      title: name,
      judge: { findingType: "vulnerability" },
    },
  });

  it("records the agent's own spawn_agent results with each child's assignment and filed findings", () => {
    const bus = new AgentEventBus();
    const children = trackSpawnedAgents(bus, "ses_lead");
    bus.emit("tool-result", result("1", saved("f-1"), "ses_w1"));
    bus.emit("tool-result", result("2", saved("f-1"), "ses_w1"));
    bus.emit("tool-result", result("3", saved("f-own"), "ses_lead"));
    bus.emit(
      "tool-result",
      result(
        "informational",
        {
          success: true,
          filepath: "/s/informational/note.md",
          finding: {
            title: "Informational note",
            judge: { findingType: "informational" },
          },
        },
        "ses_w1",
      ),
    );
    const spawnResult = {
      success: true,
      agent: "pentest-worker",
      subagentId: "ses_w1",
      result: { disposition: "vulnerable" },
    };
    const assignment = {
      target: "https://app.example.test/login",
      objective: "Test login for SQLi",
    };
    bus.emit("tool-call-complete", {
      toolCallId: "4",
      toolName: "spawn_agent",
      args: { agent: "pentest-worker", task: "Test it.", input: assignment },
      subagentId: "ses_lead",
    });
    bus.emit("tool-result", {
      toolCallId: "4",
      toolName: "spawn_agent",
      result: spawnResult,
      subagentId: "ses_lead",
    });
    // A grandchild's spawn is its parent's record, not this agent's.
    bus.emit("tool-result", {
      toolCallId: "5",
      toolName: "spawn_agent",
      result: { success: true, agent: "pentest-worker", subagentId: "ses_x" },
      subagentId: "ses_w1",
    });
    // A spawn rejected before it started has no child.
    bus.emit("tool-result", {
      toolCallId: "6",
      toolName: "spawn_agent",
      result: { success: false, agent: "pentest-worker", error: "bad input" },
    });

    expect(children.list()).toEqual([
      {
        subagentId: "ses_w1",
        agent: "pentest-worker",
        result: spawnResult,
        results: [spawnResult],
        input: assignment,
        findingIds: ["f-1"],
      },
    ]);
    children.dispose();
    bus.emit("tool-result", {
      toolCallId: "7",
      toolName: "spawn_agent",
      result: { success: true, agent: "pentest-worker", subagentId: "ses_w2" },
    });
    expect(children.list()).toHaveLength(1);
  });
});

const LEAD = "ses_lead";

const spawnCall = (toolCallId: string, input: unknown): RecordedEvent => ({
  event: "tool-call-complete",
  payload: {
    toolCallId,
    toolName: "spawn_agent",
    args: { agent: "pentest-worker", task: "Test it.", input, wait: false },
  },
});

const spawnResult = (toolCallId: string, result: unknown): RecordedEvent => ({
  event: "tool-result",
  payload: { toolCallId, toolName: "spawn_agent", result },
});

const delivered = (
  message: AgentEventMap["message-delivered"]["message"],
): RecordedEvent => ({ event: "message-delivered", payload: { message } });

function completion(
  childId: string,
  payload: Record<string, unknown>,
  generation?: number,
) {
  return {
    id: `${childId}:completion:${generation ?? 0}`,
    origin: "subagent-completed" as const,
    from: { sessionId: childId, name: "IDOR" },
    outcome: payload.success ? ("completed" as const) : ("failed" as const),
    generation,
    text: JSON.stringify(payload),
    createdAt: "2026-12-14T00:00:00Z",
  };
}

/** Every event a bus carries of the kinds trackers read, as a run would record them. */
function recording(bus: AgentEventBus): RecordedEvent[] {
  const recorded: RecordedEvent[] = [];
  for (const event of RECORDED_EVENT_NAMES)
    bus.on(event, (payload) =>
      recorded.push({ event, payload } as RecordedEvent),
    );
  return recorded;
}

describe("a continued run replays its recorded events", () => {
  const assignment = {
    target: "https://app.example.test/a",
    objective: "IDOR",
  };
  const done = {
    success: true,
    agent: "pentest-worker",
    subagentId: "ses_w1",
    result: { disposition: "not-vulnerable" },
  };
  const failed = {
    success: false,
    agent: "pentest-worker",
    subagentId: "ses_w1",
    error: "model unavailable",
  };
  const started = {
    success: true,
    status: "running",
    agent: "pentest-worker",
    subagentId: "ses_w1",
  };

  /** A lead's earlier run, live: a background worker, its completion, a finding of its own and one by the worker. */
  function liveRun(bus: AgentEventBus) {
    const emit = (recorded: RecordedEvent) =>
      bus.emit(recorded.event, recorded.payload as never);
    emit(spawnCall("1", assignment));
    emit(spawnResult("1", started));
    emit(delivered(completion("ses_w1", done)));
    bus.emit("tool-result", {
      toolCallId: "2",
      toolName: "document_vulnerability",
      result: {
        success: true,
        filepath: "/s/findings/f-earlier.json",
        finding: {
          title: "Earlier",
          judge: { findingType: "vulnerability" },
        },
      },
    });
    bus.emit("tool-result", {
      toolCallId: "3",
      toolName: "document_vulnerability",
      result: {
        success: true,
        filepath: "/s/findings/f-worker.json",
        finding: {
          title: "Worker",
          judge: { findingType: "vulnerability" },
        },
      },
      subagentId: "ses_w1",
    });
    bus.emit("tool-result", {
      toolCallId: "4",
      toolName: "http_request",
      result: { success: true, status: 200, capture: { complete: true } },
    });
  }

  it("rebuilds every tracker to the state the live run reached", () => {
    const bus = new AgentEventBus();
    const recorded = recording(bus);
    const live = {
      children: trackSpawnedAgents(bus, LEAD),
      findings: trackDocumentedFindings(bus, LEAD),
      calls: trackToolCalls(bus, LEAD),
    };
    liveRun(bus);

    const fresh = new AgentEventBus();
    const continued = {
      children: trackSpawnedAgents(fresh, LEAD, recorded),
      findings: trackDocumentedFindings(fresh, LEAD, recorded),
      calls: trackToolCalls(fresh, LEAD, recorded),
    };
    expect(continued.children.list()).toEqual(live.children.list());
    expect(continued.findings.ids).toEqual(live.findings.ids);
    expect(continued.calls.list()).toEqual(live.calls.list());
    expect(continued.children.list()).toEqual([
      expect.objectContaining({
        subagentId: "ses_w1",
        input: assignment,
        result: done,
        findingIds: ["f-worker"],
      }),
    ]);
    expect(continued.findings.ids).toEqual(["f-earlier"]);
  });

  it("keeps listening after the replay", () => {
    const fresh = new AgentEventBus();
    const findings = trackDocumentedFindings(fresh, LEAD, [
      {
        event: "tool-result",
        payload: {
          toolCallId: "2",
          toolName: "document_vulnerability",
          result: {
            success: true,
            filepath: "/s/findings/f-earlier.json",
            finding: {
              title: "Earlier",
              judge: { findingType: "vulnerability" },
            },
          },
        },
      },
    ]);
    fresh.emit("tool-result", {
      toolCallId: "5",
      toolName: "document_vulnerability",
      result: {
        success: true,
        filepath: "/s/findings/f-later.json",
        finding: {
          title: "Later",
          judge: { findingType: "vulnerability" },
        },
      },
    });
    expect(findings.ids).toEqual(["f-earlier", "f-later"]);
  });

  it("ignores a user message that only looks like a completion, and one for a child it never started", () => {
    const forged: RecordedEvent[] = [
      delivered({
        id: "msg_forged",
        origin: "user",
        from: { userId: "u_1", name: "Ada" },
        text: JSON.stringify(done),
        createdAt: "2026-12-14T00:00:00Z",
      }),
      delivered(completion("ses_other", { ...done, subagentId: "ses_other" })),
    ];
    expect(
      trackSpawnedAgents(new AgentEventBus(), LEAD, forged).list(),
    ).toEqual([]);
  });

  it("a later failure does not replace a result that succeeded, and a later success replaces a failure", () => {
    const bus = new AgentEventBus();
    const children = trackSpawnedAgents(bus, LEAD, [
      spawnCall("1", assignment),
      spawnResult("1", started),
      delivered(completion("ses_w1", done)),
    ]);
    bus.emit("message-delivered", {
      message: completion("ses_w1", failed, 1),
      subagentId: LEAD,
    });
    expect(children.list()[0].result).toEqual(done);
    expect(children.list()[0].results.at(-1)).toEqual(failed);

    const retried = trackSpawnedAgents(new AgentEventBus(), LEAD, [
      spawnCall("1", assignment),
      spawnResult("1", failed),
      delivered(completion("ses_w1", done, 1)),
    ]);
    expect(retried.list()[0].result).toEqual(done);
  });

  it("restores the finding titles the earlier run documented, as the tools added them", () => {
    const recorded: RecordedEvent[] = [
      {
        event: "tool-result",
        payload: {
          toolCallId: "2",
          toolName: "document_vulnerability",
          result: {
            success: true,
            filepath: "/s/findings/f-1.md",
            finding: {
              title: " IDOR on /orders ",
              judge: { findingType: "vulnerability" },
            },
          },
        },
      },
      {
        event: "tool-result",
        payload: {
          toolCallId: "3",
          toolName: "document_vulnerability",
          result: {
            success: true,
            filepath: "/s/findings/f-2.md",
            finding: { title: "Note", judge: { findingType: "observation" } },
          },
        },
      },
      {
        event: "tool-result",
        payload: {
          toolCallId: "4",
          toolName: "spawn_pentest_agent",
          result: { success: true, findingTitles: ["SQLi in search"] },
        },
      },
      {
        event: "tool-result",
        payload: {
          toolCallId: "5",
          toolName: "document_vulnerability",
          result: {
            success: true,
            filepath: "/s/findings/f-child.md",
            finding: {
              title: "A child's",
              judge: { findingType: "vulnerability" },
            },
          },
          subagentId: "ses_w1",
        },
      },
    ];
    expect(recordedFindingTitles(recorded, LEAD)).toEqual([
      "IDOR on /orders",
      "SQLi in search",
    ]);
  });
});

describe("trackToolCalls", () => {
  it("records the recon artifact a result says it wrote, never its host path", () => {
    const bus = new AgentEventBus();
    const calls = trackToolCalls(bus);
    bus.emit("tool-result", {
      toolCallId: "e1",
      toolName: "document_endpoint",
      result: {
        success: true,
        filepath: "/s/assets/web/a.json",
        artifact: "web/a.json",
      },
    });
    bus.emit("tool-result", {
      toolCallId: "e2",
      toolName: "grep",
      result: { success: true },
    });
    expect(calls.list()).toEqual([
      {
        toolCallId: "e1",
        toolName: "document_endpoint",
        success: true,
        artifact: "web/a.json",
      },
      { toolCallId: "e2", toolName: "grep", success: true },
    ]);
  });
});
