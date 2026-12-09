import assert from "node:assert/strict";
import { testRender } from "@opentui/react/test-utils";
import { act } from "react";
import { connectorToolName } from "../../../../core/connectors";
import { parseMcpConfig } from "../../../../core/mcpConnectors";
import { createConnectorCalls } from "../../../connector-calls";
import { ConnectorCallsProvider } from "../../../context/connector-calls";
import { SessionMcpServersProvider } from "../../../context/connectors";
import { createSessionMcpServers } from "../../../session-mcp";
import { registerBuiltinThemes, ThemeProvider } from "../../../theme";
import type { DisplayMessage } from "../../agent-display";
import { InlineApprovalPrompt } from "../../chat/approval-inline";
import { ToolRenderer } from "../tool-renderer";

registerBuiltinThemes();

const toolName = connectorToolName("mcp:tickets", "create_ticket");
assert.ok(toolName);
const servers = createSessionMcpServers(
  parseMcpConfig(
    {
      mcpServers: {
        tickets: {
          url: "https://mcp.example.test/mcp",
          headers: { "X-Tenant": "tenant-configured-value" },
          tools: { create_ticket: { readOnly: false } },
        },
      },
    },
    "/config/mcp.json",
  ),
  { disabled: false },
);
const calls = createConnectorCalls(servers.redact);

// Streaming: the preview shows the content argument as it arrives.
calls.start("tool-streaming", toolName);
calls.delta(
  "tool-streaming",
  JSON.stringify({ project: "SEC", content: "" }).slice(0, -2) +
    "Header was tenant-configured-value\\nnext",
);
// Completed and waiting for approval.
const args = {
  apiToken: "sk-row-secret",
  project: "tenant-configured-value",
};
calls.start("tool-approval", toolName);
calls.complete("tool-approval", toolName, args);

const toolRow = (
  toolCallId: string,
  status: DisplayMessage["status"],
  rowArgs: Record<string, unknown>,
): DisplayMessage => ({
  role: "tool",
  content: "",
  createdAt: new Date(0),
  toolCallId,
  toolName,
  args: rowArgs,
  status,
  // Raw content, as an older build put in a message's logs.
  logs: ["raw log tenant-configured-value"],
});

const setup = await testRender(
  <ThemeProvider>
    <SessionMcpServersProvider value={servers}>
      <ConnectorCallsProvider value={calls}>
        <box flexDirection="column">
          <ToolRenderer
            message={toolRow("tool-streaming", "streaming", {
              project: "SEC",
              content: "Header was tenant-configured-value\nnext",
            })}
          />
          <ToolRenderer message={toolRow("tool-approval", "pending", args)} />
          {/* Restored from a session saved before snapshots. */}
          <ToolRenderer
            message={toolRow("tool-restored", "completed", {
              note: "sk-restored-secret",
            })}
          />
          <InlineApprovalPrompt
            approval={{
              id: "approval-fixture",
              toolCallId: "tool-approval",
              toolName,
              args,
              tier: 2,
              timestamp: 0,
            }}
          />
        </box>
      </ConnectorCallsProvider>
    </SessionMcpServersProvider>
  </ThemeProvider>,
  { width: 200, height: 20 },
);
try {
  await act(setup.renderOnce);
  const frame = setup.captureCharFrame();
  assert.ok(frame.includes("approve all"), frame);
  assert.ok(frame.includes("Header was [redacted:X-Tenant]"), frame);
  const titles = frame.split(`${toolName} apiToken=[redacted]`).length - 1;
  // The tool row and the approval title show the same label.
  assert.ok(titles >= 2, frame);
  assert.ok(frame.includes('project="[redacted:X-Tenant]"'), frame);
  assert.ok(!frame.includes("sk-row-secret"), frame);
  assert.ok(!frame.includes("sk-restored-secret"), frame);
  assert.ok(!frame.includes("raw log"), frame);
  assert.ok(!frame.includes("tenant-configured-value"), frame);
} finally {
  await act(() => setup.renderer.destroy());
}
