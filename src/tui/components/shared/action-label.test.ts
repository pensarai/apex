import { describe, expect, it } from "vitest";
import { connectorToolName } from "../../../core/connectors";
import {
  resetObfuscation,
  setObfuscationEnabled,
} from "../../../core/obfuscation";
import type { PendingApproval } from "../../../core/operator";
import {
  deriveActionLabel,
  deriveApprovedActionLabel,
  getApprovalSummary,
  getApprovalTitle,
} from "./action-label";
import {
  type ConnectorCallSnapshot,
  connectorCallSnapshot,
  type Redact,
  unchanged,
} from "./connector-call";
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
  const summarize = (args: Record<string, unknown>, redact = unchanged) =>
    getApprovalSummary(
      makeApproval({ toolName: tool, args }),
      redact,
      connectorCallSnapshot(tool, args, redact),
    );

  it("tells apart connector writes that differ past the first argument", () => {
    const summary = (project: string) =>
      summarize({ title: "Rotate keys", project, priority: 2 });
    expect(summary("SEC")).toBe(
      `${tool} title="Rotate keys" project="SEC" priority=2`,
    );
    expect(summary("SEC")).not.toBe(summary("OPS"));
  });

  it("hides secret-looking values and shortens long ones, keeping every name", () => {
    const summary = summarize({
      body: "x".repeat(500),
      apiToken: "sk-approval-secret",
      target: { url: "https://a.example", password: "hunter2" },
    });
    expect(summary).toMatch(/body="x{47}…x{15}" \(502 chars, #[0-9a-f]{8}\)/);
    expect(summary).toContain("apiToken=[redacted]");
    expect(summary).toContain(
      'target={"url":"https://a.example","password":"[redacted]"}',
    );
    expect(summary).not.toMatch(/sk-approval-secret|hunter2/);
  });

  it('shows destinations whose names merely contain "key"', () => {
    const summary = (projectKey: string) =>
      summarize({ title: "Rotate keys", projectKey, keyId: "k-1" });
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
    const summary = summarize(
      Object.fromEntries(names.map((name) => [name, "sk-arg-value"])),
    );
    for (const name of names) expect(summary).toContain(`${name}=[redacted]`);
    expect(summary).not.toContain("sk-arg-value");
  });

  it("hides a credential header nested in an argument", () => {
    const summary = summarize({
      url: "https://a.example/hook",
      headers: { "X-Auth-Token": "sk-nested-token", Accept: "text/plain" },
    });
    expect(summary).toContain(
      'headers={"X-Auth-Token":"[redacted]","Accept":"text/plain"}',
    );
    expect(summary).not.toContain("sk-nested-token");
  });

  it("hides a credential header given as a name/value pair", () => {
    const summary = summarize({
      url: "https://a.example/hook",
      headers: [
        { name: "Authorization", value: "Bearer sk-pair-token" },
        { name: "Accept", value: "text/plain" },
      ],
      fields: [{ key: "session-id", value: "sk-pair-cookie" }],
    });
    expect(summary).toContain(
      'headers=[{"name":"Authorization","value":"[redacted]"},',
    );
    expect(summary).toContain(
      'fields=[{"key":"session-id","value":"[redacted]"}]',
    );
    expect(summary).not.toMatch(/sk-pair-token|sk-pair-cookie/);
  });

  it("tells apart long values that differ only past where they are shortened", () => {
    const root = `/srv/exports/${"nested/".repeat(12)}`;
    const show = (path: string) => {
      const args = { path };
      const snapshot = connectorCallSnapshot(tool, args, unchanged);
      const approval = makeApproval({ toolName: tool, args });
      return [
        getApprovalTitle(approval, unchanged, snapshot),
        getApprovalSummary(approval, unchanged, snapshot),
      ];
    };
    const [titleA, detailsA] = show(`${root}customers.csv`);
    const [titleB, detailsB] = show(`${root}customers.csv.bak`);
    expect(titleA).not.toBe(titleB);
    expect(detailsA).not.toBe(detailsB);
    expect(detailsA).toContain("customers.csv");
  });

  it("obfuscates a long value before shortening it", () => {
    setObfuscationEnabled(true);
    try {
      const recipient = `${"r".repeat(40)}.recipient@mail.example.com`;
      const summary = summarize({
        to: `Send to ${recipient} and archive the copy afterwards`,
      });
      expect(summary).toMatch(/to=".*\[EMAIL_\d+\]/);
      expect(summary).not.toContain("rrrr");
    } finally {
      setObfuscationEnabled(false);
      resetObfuscation();
    }
  });

  it("keeps a destination that matches part of a multiword password", () => {
    const summary = (word: string) =>
      summarize({ password: `temporary ${word}`, path: `/${word}/export.csv` });
    expect(summary("production")).toContain('path="/production/export.csv"');
    expect(summary("production")).not.toBe(summary("staging"));
  });

  it("redacts a configured credential sent as a number", () => {
    const redact = (text: string) =>
      text.replaceAll("482913", "[redacted:X-Pin]");
    expect(summarize({ pin: 482913, count: 2 }, redact)).toBe(
      `${tool} pin="[redacted:X-Pin]" count=2`,
    );
  });

  it("redacts configured credentials wherever they appear", () => {
    const redact = (text: string) =>
      text.replaceAll("sk-configured-secret", "[redacted]");
    const summary = summarize(
      {
        note: "use sk-configured-secret",
        nested: { header: 'say "sk-configured-secret"' },
        "sk-configured-secret": 1,
      },
      redact,
    );
    expect(summary).not.toContain("sk-configured-secret");
    expect(summary).toContain('note="use [redacted]"');
  });

  it("shows only the tool name without a snapshot, never the arguments", () => {
    const approval = makeApproval({
      toolName: tool,
      args: { note: "sk-unsnapshotted-value" },
    });
    expect(getApprovalSummary(approval)).toBe(tool);
    expect(getApprovalTitle(approval)).toBe(tool);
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
  const title = (args: Record<string, unknown>, redact: Redact = unchanged) =>
    getApprovalTitle(
      makeApproval({ toolName: tool, args }),
      redact,
      connectorCallSnapshot(tool, args, redact),
    );

  it("never shows a credential the details hide", () => {
    const args = { apiToken: "sk-title-secret", project: "SEC" };
    const snapshot = connectorCallSnapshot(tool, args, unchanged);
    const approval = makeApproval({ toolName: tool, args });
    expect(getApprovalTitle(approval, unchanged, snapshot)).toBe(
      `${tool} apiToken=[redacted]`,
    );
    expect(getApprovalSummary(approval, unchanged, snapshot)).toContain(
      "apiToken=[redacted]",
    );
  });

  it("redacts configured credentials from the description", () => {
    expect(
      title(
        {
          toolCallDescription: "File it with sk-configured-secret",
          project: "SEC",
        },
        (text) => text.replaceAll("sk-configured-secret", "[redacted]"),
      ),
    ).toBe("File it with [redacted]");
  });

  it("hides from the description what the call sends under a credential name", () => {
    expect(
      title({
        toolCallDescription: "Reset alice's password to Winter-2026!",
        user: "alice",
        newPassword: "Winter-2026!",
        headers: [{ name: "Authorization", value: "sk-described-pair" }],
      }),
    ).toBe("Reset alice's password to [redacted]");
    expect(
      title({
        toolCallDescription: "Call with sk-described-pair",
        headers: [{ name: "Authorization", value: "sk-described-pair" }],
      }),
    ).toBe("Call with [redacted]");
  });

  it("hides the call's own credential where it overlaps a configured one", () => {
    const redact = (text: string) =>
      text.replaceAll("tenant-42", "[redacted:X-Tenant]");
    expect(
      title(
        {
          toolCallDescription: "Log in with pw-tenant-42-suffix",
          password: "pw-tenant-42-suffix",
        },
        redact,
      ),
    ).toBe("Log in with [redacted]");
  });

  it("hides the call's own bearer token without its scheme", () => {
    expect(
      title({
        toolCallDescription: "Use token sk-bare-token-value",
        headers: [
          { name: "Authorization", value: "Bearer sk-bare-token-value" },
        ],
      }),
    ).toBe("Use token [redacted]");
    expect(
      title({
        toolCallDescription: "Use token sk-bare-token-value",
        headers: { Authorization: "Bearer sk-bare-token-value" },
      }),
    ).toBe("Use token [redacted]");
    expect(
      title({
        toolCallDescription: "Use token sk-bare-token-value",
        headers: [
          { name: "Authorization", value: "Custom sk-bare-token-value" },
        ],
      }),
    ).toBe("Use token [redacted]");
  });

  it("is the label the tool row and the live status show", () => {
    const redact = (text: string) =>
      text.replaceAll("sk-configured-secret", "[redacted:X-Key]");
    const args = {
      apiToken: "sk-row-secret",
      note: "sk-configured-secret",
    };
    const connectorCall = connectorCallSnapshot(tool, args, redact);
    const shown = getApprovalTitle(
      makeApproval({ toolName: tool, args }),
      redact,
      connectorCall,
    );
    expect(shown).toBe(`${tool} apiToken=[redacted]`);
    expect(getToolDisplayLabel(tool, args, { redact, connectorCall })).toBe(
      shown,
    );
    expect(
      getToolDisplayLabel(tool, args, {
        preferDescription: true,
        redact,
        connectorCall,
      }),
    ).toBe(shown);
    expect(deriveActionLabel(tool, args, redact, connectorCall)).toBe(shown);
    const note = { note: "sk-configured-secret" };
    expect(
      getToolSummary(
        tool,
        note,
        redact,
        connectorCallSnapshot(tool, note, redact),
      ),
    ).toBe(`${tool} note="[redacted:X-Key]"`);
  });

  it("leaves other tools' titles as they were", () => {
    const approval = makeApproval();
    expect(getApprovalTitle(approval)).toBe(
      deriveApprovedActionLabel(approval),
    );
  });
});

describe("connectorCallSnapshot while streaming", () => {
  const tool = connectorToolName("mcp:files", "write_file")!;

  it("leaves out the argument still arriving and the unfinished line", () => {
    const snapshot: ConnectorCallSnapshot = connectorCallSnapshot(
      tool,
      { path: "/out.csv", content: "line one sk-cfg-value\nline tw" },
      (text) => text.replaceAll("sk-cfg-value", "[redacted:X-Key]"),
      { streaming: true },
    );
    expect(snapshot.args).toEqual([["path", '"/out.csv"']]);
    expect(snapshot.preview).toEqual(["line one [redacted:X-Key]"]);
  });
});
