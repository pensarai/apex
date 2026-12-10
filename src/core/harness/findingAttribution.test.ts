import { tool } from "ai";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import { CanonicalCapabilityInvoker } from "../code-mode/capabilityInvoker";
import { AgentEventBus } from "../eventBus";
import {
  documentedFindingId,
  trackDocumentedFindings,
} from "./findingAttribution";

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
      }),
    ).toBe("2026-12-08-sqli-on-login");
    expect(
      documentedFindingId({
        success: true,
        filepath: "C:\\s\\findings\\2026-12-08-idor.md",
      }),
    ).toBe("2026-12-08-idor");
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
    const saved = { success: true, filepath: "/s/findings/2026-12-08-a.md" };
    bus.emit("tool-result", result("1", saved, "ses_child"));
    bus.emit("tool-result", result("2", saved, "ses_child"));
    bus.emit("tool-result", result("3", { success: false }, "ses_child"));
    bus.emit(
      "tool-result",
      result(
        "4",
        { success: true, filepath: "/s/findings/2026-12-08-b.md" },
        "ses_grandchild",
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
        { success: true, filepath: "/s/findings/2026-12-08-c.md" },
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
