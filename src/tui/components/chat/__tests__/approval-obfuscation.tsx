import assert from "node:assert/strict";
import { testRender } from "@opentui/react/test-utils";
import { act } from "react";
import { connectorToolName } from "../../../../core/connectors";
import { setObfuscationEnabled } from "../../../../core/obfuscation";
import { installObfuscationTextPatch } from "../../../obfuscation/patch";
import { registerBuiltinThemes, ThemeProvider } from "../../../theme";
import { InlineApprovalPrompt } from "../approval-inline";

registerBuiltinThemes();
installObfuscationTextPatch();
setObfuscationEnabled(true);

const toolName = connectorToolName("mcp:mail", "send_message");
assert.ok(toolName);
const setup = await testRender(
  <ThemeProvider>
    <InlineApprovalPrompt
      approval={{
        id: "approval-fixture",
        toolCallId: "tool-fixture",
        toolName,
        args: {
          toolCallDescription: "Mail the report to alice@acme-corp.com",
          subject: "Report",
          to: "alice@acme-corp.com",
          host: "db1.internal.acme-corp.com",
        },
        tier: 2,
        timestamp: 0,
      }}
    />
  </ThemeProvider>,
  { width: 200, height: 12 },
);
try {
  await act(setup.renderOnce);
  const frame = setup.captureCharFrame();
  assert.ok(frame.includes("approve all"), frame);
  assert.ok(frame.includes("subject="), frame);
  assert.ok(!frame.includes("alice@acme-corp.com"), frame);
  assert.ok(!frame.includes("db1.internal.acme-corp.com"), frame);
} finally {
  await act(() => setup.renderer.destroy());
}
