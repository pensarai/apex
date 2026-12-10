import assert from "node:assert/strict";
import { testRender } from "@opentui/react/test-utils";
import { act, type ReactNode } from "react";
import { connectorToolName } from "../../../../core/connectors";
import { parseMcpConfig } from "../../../../core/mcpConnectors";
import { setObfuscationEnabled } from "../../../../core/obfuscation";
import type { PendingApproval } from "../../../../core/operator";
import { SessionMcpServersProvider } from "../../../context/connectors";
import { TerminalDimensionsProvider } from "../../../context/dimensions";
import { installObfuscationTextPatch } from "../../../obfuscation/patch";
import { createSessionMcpServers } from "../../../session-mcp";
import { registerBuiltinThemes, ThemeProvider } from "../../../theme";
import type { DisplayMessage } from "../../agent-display";
import { InlineApprovalPrompt } from "../../chat/approval-inline";
import { MessageList } from "../../chat/message-list";
import { SubagentHub } from "../../operator-dashboard/subagent-hub";
import { ToolRenderer } from "../tool-renderer";

registerBuiltinThemes();
installObfuscationTextPatch();
setObfuscationEnabled(true);

const toolName = connectorToolName("mcp:tickets", "create_ticket");
assert.ok(toolName);
const servers = createSessionMcpServers(
  parseMcpConfig(
    {
      mcpServers: {
        tickets: {
          command: "tickets-mcp",
          env: {
            TENANT: "tenant-configured-value",
            SIGNING_KEY: "first-part\nsecond-part",
          },
          tools: { create_ticket: { readOnly: false } },
        },
      },
    },
    "/config/mcp.json",
  ),
  { disabled: false },
);

interface Call {
  streaming: Record<string, unknown>;
  streamingLogs: string[];
  interrupted: Record<string, unknown>;
  interruptedLogs: string[];
  pending: Record<string, unknown>;
  completed: Record<string, unknown>;
  approval: Record<string, unknown>;
}

// As the model sent them.
const sent: Call = {
  streaming: { project: "SEC", content: "intro\nfirst-part\nsec" },
  streamingLogs: ["intro", "first-part", "sec"],
  // Stopped one character short of a configured value.
  interrupted: { title: "Rotate tenant-configured-valu" },
  interruptedLogs: ["Rotate tenant-configured-valu"],
  pending: { title: "Rotate tenant-configured-value", project: "OPS" },
  completed: { title: "Mail alice@acme-corp.com", project: "OPS" },
  approval: {
    title: "Rotate",
    destination: "board tenant-configured-value",
    notify: "alice@acme-corp.com",
  },
};
// The same calls with the configured values masked by hand. The multiline
// value's first line is held back while it streams, and an interrupted call's
// unfinished value stays held back.
const masked: Call = {
  streaming: { project: "SEC", content: "intro\n" },
  streamingLogs: ["intro", ""],
  interrupted: { title: "Rotate " },
  interruptedLogs: ["Rotate "],
  pending: { title: "Rotate ****alue", project: "OPS" },
  completed: sent.completed,
  approval: { ...sent.approval, destination: "board ****alue" },
};

const row = (
  toolCallId: string,
  status: DisplayMessage["status"],
  args: Record<string, unknown>,
  logs?: string[],
): DisplayMessage => ({
  role: "tool",
  content: "",
  createdAt: new Date(0),
  toolCallId,
  toolName,
  args,
  status,
  ...(logs && { logs }),
  ...(status === "completed" && { result: "created" }),
});

const approval = (args: Record<string, unknown>): PendingApproval => ({
  id: "approval-fixture",
  toolCallId: "call-approval",
  toolName,
  args,
  tier: 2,
  timestamp: 0,
});

const view = (call: Call) => (
  <box flexDirection="column">
    <ToolRenderer
      message={row(
        "call-streaming",
        "streaming",
        call.streaming,
        call.streamingLogs,
      )}
    />
    <ToolRenderer
      message={row(
        "call-interrupted",
        "error",
        call.interrupted,
        call.interruptedLogs,
      )}
    />
    <ToolRenderer message={row("call-pending", "pending", call.pending)} />
    <ToolRenderer
      message={row("call-completed", "completed", call.completed)}
    />
    <InlineApprovalPrompt approval={approval(call.approval)} />
  </box>
);

async function render(node: ReactNode): Promise<string> {
  const setup = await testRender(<ThemeProvider>{node}</ThemeProvider>, {
    width: 200,
    height: 24,
  });
  try {
    await act(setup.renderOnce);
    return setup.captureCharFrame();
  } finally {
    await act(() => setup.renderer.destroy());
  }
}

const connectorFrame = await render(
  <SessionMcpServersProvider value={servers}>
    {view(sent)}
  </SessionMcpServersProvider>,
);
// Without any MCP config, the masked calls take the path every tool takes.
const plainFrame = await render(view(masked));

assert.equal(connectorFrame, plainFrame);
assert.ok(connectorFrame.includes("approve all"), connectorFrame);
assert.ok(
  connectorFrame.includes(`${toolName} Rotate ****alue`),
  connectorFrame,
);
assert.ok(
  connectorFrame.includes('destination="board ****alue"'),
  connectorFrame,
);
// Obfuscation applies to connector calls as to any tool.
assert.ok(connectorFrame.includes("Mail [EMAIL_1]"), connectorFrame);
assert.ok(connectorFrame.includes('notify="[EMAIL_1]"'), connectorFrame);
for (const raw of ["tenant-configured-valu", "first-part", "alice@"]) {
  assert.ok(!connectorFrame.includes(raw), connectorFrame);
}

// The live status line under a running call shows the same label.
const listFrame = await render(
  <SessionMcpServersProvider value={servers}>
    <MessageList
      messages={[row("call-pending", "pending", sent.pending)]}
      isRunning
    />
  </SessionMcpServersProvider>,
);
assert.equal(
  listFrame.split(`${toolName} Rotate ****alue`).length - 1,
  2,
  listFrame,
);
assert.ok(!listFrame.includes("tenant-configured-value"), listFrame);

// The subagent list's last-activity line, with obfuscation on.
const hubFrame = await render(
  <TerminalDimensionsProvider>
    <SessionMcpServersProvider value={servers}>
      <SubagentHub
        sorted={[
          {
            id: "child",
            name: "child",
            status: "running",
            spawnedAt: new Date(0),
            input: null,
            messages: [
              row("call-child", "pending", {
                title: "Mail alice@acme-corp.com about tenant-configured-value",
              }),
            ],
          },
          {
            id: "stopped",
            name: "stopped",
            status: "completed",
            spawnedAt: new Date(0),
            input: null,
            messages: [row("call-stopped", "error", sent.interrupted)],
          },
        ]}
        onSelect={() => {}}
      />
    </SessionMcpServersProvider>
  </TerminalDimensionsProvider>,
);
assert.ok(
  hubFrame.includes(`${toolName} Mail [EMAIL_1] about ****alue`),
  hubFrame,
);
for (const raw of ["tenant-configured-valu", "alice@"]) {
  assert.ok(!hubFrame.includes(raw), hubFrame);
}
