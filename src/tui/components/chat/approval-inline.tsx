/**
 * Inline Approval Prompt Components
 *
 * Approval UI rendered inline within the chat flow.
 * Provides visual context for pending approvals.
 */

import type { PendingApproval } from "../../../core/operator";
import { useConnectorCalls } from "../../context/connector-calls";
import { useSessionMcpServers } from "../../context/connectors";
import { useObfuscation } from "../../context/obfuscation";
import { useTheme } from "../../theme";
import { getApprovalSummary, getApprovalTitle } from "../shared";

interface InlineApprovalPromptProps {
  approval: PendingApproval;
}

export function InlineApprovalPrompt({ approval }: InlineApprovalPromptProps) {
  const { colors } = useTheme();

  const { redact } = useSessionMcpServers();
  const connectorCall = useConnectorCalls().get(approval.toolCallId);
  // Obfuscated before shortening, so redo it on toggle.
  useObfuscation();
  const label = getApprovalTitle(approval, redact, connectorCall);
  const summary = getApprovalSummary(approval, redact, connectorCall);
  const showSummaryLine = summary !== label;

  return (
    <box flexDirection="row" marginTop={1}>
      {/* Yellow left border for pending approval */}
      <text fg={colors.warning}>{"  │ "}</text>

      <box flexDirection="column">
        <box flexDirection="row" marginBottom={showSummaryLine ? 1 : 0}>
          {/* Children, not `content`, so the obfuscation hooks see the text. */}
          <text fg={colors.text}>{label}</text>
        </box>

        {showSummaryLine && (
          <box flexDirection="row" gap={1}>
            <text fg={colors.warning}>?</text>
            <text fg={colors.info}>{summary}</text>
          </box>
        )}

        {/* Shortcut hints */}
        <box flexDirection="row" gap={2} marginLeft={2} marginTop={1}>
          <text fg={colors.primary}>Y</text>
          <text fg={colors.textMuted}>approve</text>
          <text fg={colors.secondary}>A</text>
          <text fg={colors.textMuted}>approve all</text>
          <text fg={colors.textMuted}>or type to redirect</text>
        </box>
      </box>
    </box>
  );
}
