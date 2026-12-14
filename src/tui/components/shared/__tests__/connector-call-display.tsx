import assert from "node:assert/strict";
import { testRender } from "@opentui/react/test-utils";
import { act, type ReactNode } from "react";
import { connectorToolName } from "../../../../core/connectors";
import { setObfuscationEnabled } from "../../../../core/obfuscation";
import { TerminalDimensionsProvider } from "../../../context/dimensions";
import { installObfuscationTextPatch } from "../../../obfuscation/patch";
import { registerBuiltinThemes, ThemeProvider } from "../../../theme";
import type { DisplayMessage } from "../../agent-display";
import { MessageList } from "../../chat/message-list";
import { SubagentHub } from "../../operator-dashboard/subagent-hub";
import { ToolRenderer } from "../tool-renderer";

registerBuiltinThemes();
installObfuscationTextPatch();
setObfuscationEnabled(true);

const toolName = connectorToolName("mcp:tickets", "create_ticket");
assert.ok(toolName);

const row = (
  toolCallId: string,
  status: DisplayMessage["status"],
  args: Record<string, unknown>,
): DisplayMessage => ({
  role: "tool",
  content: "",
  createdAt: new Date(0),
  toolCallId,
  toolName,
  args,
  status,
  ...(status === "completed" && { result: "created" }),
});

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

const pending = { title: "Rotate the key", project: "OPS" };
const mail = { title: "Mail alice@acme-corp.com", project: "OPS" };

// A connector call renders like any tool, and obfuscation applies to it.
const toolFrame = await render(
  <box flexDirection="column">
    <ToolRenderer message={row("call-pending", "pending", pending)} />
    <ToolRenderer message={row("call-completed", "completed", mail)} />
  </box>,
);
assert.ok(toolFrame.includes(`${toolName} Rotate the key`), toolFrame);
assert.ok(toolFrame.includes(`${toolName} Mail [EMAIL_1]`), toolFrame);
assert.ok(!toolFrame.includes("alice@"), toolFrame);

// The live status line under a running call shows the same label.
const listFrame = await render(
  <MessageList
    messages={[row("call-pending", "pending", pending)]}
    isRunning
  />,
);
assert.equal(
  listFrame.split(`${toolName} Rotate the key`).length - 1,
  2,
  listFrame,
);

// The subagent list's last-activity line, with obfuscation on.
const hubFrame = await render(
  <TerminalDimensionsProvider>
    <SubagentHub
      sorted={[
        {
          id: "child",
          name: "child",
          status: "running",
          spawnedAt: new Date(0),
          input: null,
          messages: [row("call-child", "pending", mail)],
        },
      ]}
      onSelect={() => {}}
    />
  </TerminalDimensionsProvider>,
);
assert.ok(hubFrame.includes(`${toolName} Mail [EMAIL_1]`), hubFrame);
assert.ok(!hubFrame.includes("alice@"), hubFrame);
