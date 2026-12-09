import { describe, expect, it } from "vitest";
import { connectorToolName } from "../../../core/connectors";
import type { PendingApproval } from "../../../core/operator";
import {
  deriveActionLabel,
  deriveApprovedActionLabel,
  getApprovalSummary,
  getApprovalTitle,
} from "./action-label";
import { getToolDisplayLabel, getToolSummary } from "./tool-registry";

function makeApproval(
  overrides: Partial<PendingApproval> = {},
): PendingApproval {
  return {
    id: "apr_1777922893504_0d385b65",
    toolName: "execute_command",
    toolCallId: "tc_test_1",
    args: { command: "ls -la" },
    tier: 1,
    timestamp: 0,
    ...overrides,
  };
}

describe("deriveApprovedActionLabel", () => {
  it("returns args.toolCallDescription when present and non-empty", () => {
    const approval = makeApproval({
      args: {
        command: "ffuf -u https://example.com/FUZZ -w wordlist.txt",
        toolCallDescription: "Running ffuf against example.com",
      },
    });

    expect(deriveApprovedActionLabel(approval)).toBe(
      "Running ffuf against example.com",
    );
  });

  it("trims whitespace from the description", () => {
    const approval = makeApproval({
      args: {
        toolCallDescription: "  Running scan  \n",
      },
    });

    expect(deriveApprovedActionLabel(approval)).toBe("Running scan");
  });

  it("falls back to getToolSummary when description is absent", () => {
    const approval = makeApproval({
      toolName: "execute_command",
      args: { command: "ls -la" },
    });

    expect(deriveApprovedActionLabel(approval)).toBe("$ ls -la");
  });

  it("falls back to getToolSummary when description is an empty string", () => {
    const approval = makeApproval({
      toolName: "http_request",
      args: {
        url: "https://example.com/api/users",
        method: "GET",
        toolCallDescription: "",
      },
    });

    expect(deriveApprovedActionLabel(approval)).toBe(
      "GET https://example.com/api/users",
    );
  });

  it("falls back to getToolSummary when description is whitespace only", () => {
    const approval = makeApproval({
      toolName: "http_request",
      args: {
        url: "https://example.com/api/users",
        toolCallDescription: "   \n\t  ",
      },
    });

    expect(deriveApprovedActionLabel(approval)).toBe(
      "GET https://example.com/api/users",
    );
  });

  it("ignores a non-string toolCallDescription and falls back to summary", () => {
    const approval = makeApproval({
      toolName: "execute_command",
      args: {
        command: "ls -la",
        toolCallDescription: 42 as unknown as string,
      },
    });

    expect(deriveApprovedActionLabel(approval)).toBe("$ ls -la");
  });

  it("delegates to deriveActionLabel with the same precedence", () => {
    const approval = makeApproval({
      toolName: "execute_command",
      args: {
        command: "gobuster -u https://example.com",
        toolCallDescription: "Running gobuster against example.com",
      },
    });

    expect(deriveApprovedActionLabel(approval)).toBe(
      deriveActionLabel(approval.toolName, approval.args),
    );
  });
});

describe("deriveActionLabel", () => {
  it("returns the description when present", () => {
    expect(
      deriveActionLabel("execute_command", {
        command: "gobuster -u https://example.com",
        toolCallDescription: "Running gobuster against example.com",
      }),
    ).toBe("Running gobuster against example.com");
  });

  it("falls back to getToolSummary for execute_command in auto mode", () => {
    expect(
      deriveActionLabel("execute_command", {
        command: "gobuster -u https://example.com -w wordlist.txt",
      }),
    ).toBe("$ gobuster -u https://example.com -w wordlist.txt");
  });

  it("handles undefined args without throwing", () => {
    expect(deriveActionLabel("scratchpad", undefined)).toBe("note");
  });

  it("labels context compaction without exposing the synthetic tool name", () => {
    expect(
      deriveActionLabel("summarize_conversation", {
        reason: "Compacting context to continue",
        messageCount: 20,
      }),
    ).toBe("Compacting");
  });

  it("handles empty args gracefully (returns the tool name itself)", () => {
    expect(deriveActionLabel("custom_tool", {})).toBe("custom_tool");
  });
});

describe("getApprovalSummary", () => {
  const tool = connectorToolName("mcp:tickets", "create_ticket")!;

  it("tells apart connector writes that differ past the first argument", () => {
    const summary = (project: string) =>
      getApprovalSummary(
        makeApproval({
          toolName: tool,
          args: { title: "Rotate keys", project, priority: 2 },
        }),
      );
    expect(summary("SEC")).toBe(
      `${tool} title="Rotate keys" project="SEC" priority=2`,
    );
    expect(summary("SEC")).not.toBe(summary("OPS"));
  });

  it("hides secret-looking values and shortens long ones, keeping every name", () => {
    const summary = getApprovalSummary(
      makeApproval({
        toolName: tool,
        args: {
          body: "x".repeat(500),
          apiToken: "sk-approval-secret",
          target: { url: "https://a.example", password: "hunter2" },
        },
      }),
    );
    expect(summary).toMatch(/body="x{47}…x{15}" \(502 chars, #[0-9a-f]{8}\)/);
    expect(summary).toContain("apiToken=[redacted]");
    expect(summary).toContain(
      'target={"url":"https://a.example","password":"[redacted]"}',
    );
    expect(summary).not.toMatch(/sk-approval-secret|hunter2/);
  });

  it('shows destinations whose names merely contain "key"', () => {
    const summary = (projectKey: string) =>
      getApprovalSummary(
        makeApproval({
          toolName: tool,
          args: { title: "Rotate keys", projectKey, keyId: "k-1" },
        }),
      );
    expect(summary("OPS")).toBe(
      `${tool} title="Rotate keys" projectKey="OPS" keyId="k-1"`,
    );
    expect(summary("OPS")).not.toBe(summary("SEC"));
  });

  it("hides every credential-type argument name, in any case or spelling", () => {
    const names = [
      "token",
      "password",
      "secret",
      "apiKey",
      "api_key",
      "API-KEY",
      "Authorization",
      "accessToken",
      "refresh_token",
      "clientSecret",
      "Proxy-Authorization",
      "Set-Cookie",
      "X-Auth-Token",
      "x_auth_token",
      "PRIVATE-TOKEN",
      "sessionId",
      "credentials",
      "db_passwd",
      "authHeader",
      "Cookie",
      "privateKey",
      "private_key",
    ];
    const summary = getApprovalSummary(
      makeApproval({
        toolName: tool,
        args: Object.fromEntries(names.map((name) => [name, "sk-arg-value"])),
      }),
    );
    for (const name of names) expect(summary).toContain(`${name}=[redacted]`);
    expect(summary).not.toContain("sk-arg-value");
  });

  it("hides a credential header nested in an argument", () => {
    const summary = getApprovalSummary(
      makeApproval({
        toolName: tool,
        args: {
          url: "https://a.example/hook",
          headers: { "X-Auth-Token": "sk-nested-token", Accept: "text/plain" },
        },
      }),
    );
    expect(summary).toContain(
      'headers={"X-Auth-Token":"[redacted]","Accept":"text/plain"}',
    );
    expect(summary).not.toContain("sk-nested-token");
  });

  it("tells apart long values that differ only past where they are shortened", () => {
    const root = `/srv/exports/${"nested/".repeat(12)}`;
    const show = (path: string) => {
      const approval = makeApproval({ toolName: tool, args: { path } });
      return [getApprovalTitle(approval), getApprovalSummary(approval)];
    };
    const [titleA, detailsA] = show(`${root}customers.csv`);
    const [titleB, detailsB] = show(`${root}customers.csv.bak`);
    expect(titleA).not.toBe(titleB);
    expect(detailsA).not.toBe(detailsB);
    expect(detailsA).toContain("customers.csv");
  });

  it("redacts a configured credential sent as a number", () => {
    const redact = (text: string) =>
      text.replaceAll("482913", "[redacted:X-Pin]");
    const summary = getApprovalSummary(
      makeApproval({ toolName: tool, args: { pin: 482913, count: 2 } }),
      redact,
    );
    expect(summary).toBe(`${tool} pin="[redacted:X-Pin]" count=2`);
  });

  it("redacts configured credentials wherever they appear", () => {
    const redact = (text: string) =>
      text.replaceAll("sk-configured-secret", "[redacted]");
    const summary = getApprovalSummary(
      makeApproval({
        toolName: tool,
        args: {
          note: "use sk-configured-secret",
          nested: { header: 'say "sk-configured-secret"' },
          "sk-configured-secret": 1,
        },
      }),
      redact,
    );
    expect(summary).not.toContain("sk-configured-secret");
    expect(summary).toContain('note="use [redacted]"');
  });

  it("leaves other tools' summaries as they were", () => {
    const approval = makeApproval();
    expect(getApprovalSummary(approval)).toBe(
      getToolSummary(approval.toolName, approval.args),
    );
  });
});

describe("getApprovalTitle", () => {
  const tool = connectorToolName("mcp:tickets", "create_ticket")!;

  it("never shows a credential the details hide", () => {
    const approval = makeApproval({
      toolName: tool,
      args: { apiToken: "sk-title-secret", project: "SEC" },
    });
    expect(getApprovalTitle(approval)).toBe(`${tool} apiToken=[redacted]`);
    expect(getApprovalSummary(approval)).toContain("apiToken=[redacted]");
  });

  it("redacts configured credentials from the description", () => {
    const approval = makeApproval({
      toolName: tool,
      args: {
        toolCallDescription: "File it with sk-configured-secret",
        project: "SEC",
      },
    });
    expect(
      getApprovalTitle(approval, (text) =>
        text.replaceAll("sk-configured-secret", "[redacted]"),
      ),
    ).toBe("File it with [redacted]");
  });

  it("is the label the tool row and the live status show", () => {
    const redact = (text: string) =>
      text.replaceAll("sk-configured-secret", "[redacted:X-Key]");
    const args = {
      apiToken: "sk-row-secret",
      note: "sk-configured-secret",
    };
    const title = getApprovalTitle(
      makeApproval({ toolName: tool, args }),
      redact,
    );
    expect(title).toBe(`${tool} apiToken=[redacted]`);
    expect(getToolDisplayLabel(tool, args, { redact })).toBe(title);
    expect(
      getToolDisplayLabel(tool, args, { preferDescription: true, redact }),
    ).toBe(title);
    expect(deriveActionLabel(tool, args, redact)).toBe(title);
    expect(getToolSummary(tool, { note: "sk-configured-secret" }, redact)).toBe(
      `${tool} note="[redacted:X-Key]"`,
    );
  });

  it("leaves other tools' titles as they were", () => {
    const approval = makeApproval();
    expect(getApprovalTitle(approval)).toBe(
      deriveApprovedActionLabel(approval),
    );
  });
});
