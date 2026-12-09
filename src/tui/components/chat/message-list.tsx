/**
 * Session Message List Component
 *
 * Scrollable container for chat messages with auto-scroll.
 * Unified for both chat and operator modes.
 */

import type { BoxRenderable } from "@opentui/core";
import { memo } from "react";
import type { PendingModelLoad } from "../../../core/eventBus";
import type { PendingApproval } from "../../../core/operator";
import { useConnectorCalls } from "../../context/connector-calls";
import { useSessionMcpServers } from "../../context/connectors";
import { useObfuscation } from "../../context/obfuscation";
import { useTheme } from "../../theme";
import type { DisplayMessage } from "../agent-display";
import {
  deriveActionLabel,
  getApprovalTitle,
  getStableMessageKey,
  isToolMessage,
  MessageRenderer,
} from "../shared";
import { InlineApprovalPrompt } from "./approval-inline";
import {
  BasetenFirstTokenWait,
  LoadingIndicator,
  type LoadingState,
} from "./loading-indicator";

/** Tools that spawn subagents — show "Waiting for agents" instead of "Executing" */
const SUBAGENT_TOOLS = new Set([
  "run_pentest_workflow",
  "spawn_pentest_swarm",
  "spawn_pentest_agent",
  "run_attack_surface",
  "spawn_coding_agent",
  "delegate_to_auth_subagent",
]);

/**
 * Determine loading state based on message context
 */
function getLoadingState(
  _messages: DisplayMessage[],
  hasPendingTool: boolean,
  isLastAssistant: boolean,
  pendingToolName: string | null,
): LoadingState {
  if (hasPendingTool) {
    if (pendingToolName === "summarize_conversation") return "compacting";
    if (pendingToolName && SUBAGENT_TOOLS.has(pendingToolName)) {
      return "waiting";
    }
    return "executing";
  }
  if (isLastAssistant) {
    return "streaming";
  }
  return "thinking";
}

interface PendingToolInfo {
  toolName: string;
  toolCallId?: string;
  args: Record<string, unknown>;
}

/** Most recent pending or streaming tool message in the last 5, or null. */
function getPendingToolInfo(
  messages: DisplayMessage[],
): PendingToolInfo | null {
  const recentMessages = messages.slice(-5);
  for (const msg of recentMessages.reverse()) {
    if (
      isToolMessage(msg) &&
      (msg.status === "pending" || msg.status === "streaming") &&
      msg.toolName
    ) {
      return {
        toolName: msg.toolName,
        toolCallId: msg.toolCallId,
        args: msg.args ?? {},
      };
    }
  }
  return null;
}

export interface MessageListProps {
  /** Messages to display */
  messages: DisplayMessage[];
  /** Index of currently streaming message */
  streamingMessageIndex?: number;
  /** Is agent currently running */
  isRunning?: boolean;
  modelLoading?: PendingModelLoad | null;
  /** Display variant */
  variant?: "chat" | "operator" | "subagent";
  /** Username for chat variant */
  username?: string;
  /** Empty state message */
  emptyMessage?: string;
  onOperatorWelcomeHeightChange?: (height: number) => void;
  /** Whether scroll is focused */
  focused?: boolean;
  /** Verbose mode for tool display */
  verbose?: boolean;
  /** Expanded logs for tool display */
  expandedLogs?: boolean;
  /** Pending approvals to show inline */
  pendingApprovals?: PendingApproval[];
  /** Whether there's a pending tool execution */
  hasPendingTool?: boolean;
  /** Last approved action, labelled while no tool is pending */
  lastApprovedAction?: PendingApproval | null;
}

/**
 * Message list with auto-scroll and empty state handling
 */
export const MessageList = memo(function MessageList({
  messages,
  streamingMessageIndex = -1,
  isRunning = false,
  modelLoading,
  variant = "operator",
  username = "user",
  emptyMessage,
  onOperatorWelcomeHeightChange,
  focused = true,
  verbose = false,
  expandedLogs = false,
  pendingApprovals = [],
  hasPendingTool = false,
  lastApprovedAction = null,
}: MessageListProps) {
  const { colors } = useTheme();
  const { redact } = useSessionMcpServers();
  const connectorCalls = useConnectorCalls();
  // Labels are obfuscated before they are shortened, so redo them on toggle.
  useObfuscation();
  const hasMessages = messages.length > 0;
  const lastMessage = messages[messages.length - 1];
  const isLastAssistant = lastMessage?.role === "assistant";
  const hasPendingApproval = pendingApprovals.length > 0;

  return (
    <scrollbox
      style={{
        rootOptions: {
          flexGrow: 1,
          flexShrink: 1,
          width: "100%",
          overflow: "hidden",
        },
        contentOptions: {
          paddingLeft: 2,
          paddingRight: 2,
          paddingBottom: 2,
          flexDirection: "column",
        },
        scrollbarOptions: {
          trackOptions: {
            foregroundColor: colors.textMuted,
            backgroundColor: colors.backgroundElement,
          },
        },
      }}
      stickyScroll={true}
      stickyStart="bottom"
      focused={focused}
    >
      {/* Empty state - Operator mode */}
      {!hasMessages && !modelLoading && variant === "operator" && (
        <box
          flexDirection="column"
          marginTop={1}
          onSizeChange={function (this: BoxRenderable) {
            onOperatorWelcomeHeightChange?.(this.height + 2);
          }}
        >
          <text fg={colors.primary}>Operator Mode Active</text>
          <text fg={colors.textMuted}>
            {emptyMessage ||
              'Type a directive to begin (e.g., "Explore the attack surface").'}
          </text>
          <box flexDirection="column" gap={0} marginTop={1}>
            <text fg={colors.text}>Tips:</text>
            <box flexDirection="row">
              <text fg={colors.primary}>/</text>
              <text fg={colors.textMuted}> - Create or use skills</text>
            </box>
            <box flexDirection="row">
              <text fg={colors.primary}>Shift+Tab</text>
              <text fg={colors.textMuted}>
                {" "}
                - Cycle Approvals On, Approvals Off, and Plan
              </text>
            </box>
          </box>
        </box>
      )}

      {/* Empty state - Subagent mode (minimal, no tips) */}
      {!hasMessages && !modelLoading && variant === "subagent" && (
        <box marginTop={2}>
          <text fg={colors.textMuted}>
            {emptyMessage || "No messages from this agent yet."}
          </text>
        </box>
      )}

      {/* Empty state - Chat mode */}
      {!hasMessages && !modelLoading && variant === "chat" && (
        <box flexDirection="column" gap={1} marginTop={2}>
          <text fg={colors.primary}>Ready</text>
          <text fg={colors.textMuted}>
            {emptyMessage || "Type a directive to begin exploring."}
          </text>
          <box flexDirection="column" gap={0} marginTop={1}>
            <text fg={colors.text}>Tips:</text>
            <box flexDirection="row">
              <text fg={colors.primary}>/config</text>
              <text fg={colors.textMuted}>
                {" "}
                - Configure target and settings
              </text>
            </box>
            <box flexDirection="row">
              <text fg={colors.primary}>Ctrl+B</text>
              <text fg={colors.textMuted}> - Toggle sidebar</text>
            </box>
            <box flexDirection="row">
              <text fg={colors.primary}>Ctrl+C</text>
              <text fg={colors.textMuted}> - Stop current action</text>
            </box>
          </box>
        </box>
      )}

      {/* Messages */}
      {messages.map((msg, idx) => (
        <MessageRenderer
          key={getStableMessageKey(msg, variant)}
          message={msg}
          isStreaming={isRunning && idx === streamingMessageIndex}
          verbose={verbose}
          expandedLogs={expandedLogs}
          variant={variant === "subagent" ? "operator" : variant}
          username={username}
        />
      ))}

      {/* Loading indicator - show when running but not when there's a pending approval */}
      {isRunning &&
        !hasPendingApproval &&
        (hasMessages || modelLoading) &&
        (() => {
          if (modelLoading?.firstTokenStartedAt != null)
            return (
              <BasetenFirstTokenWait
                startedAt={modelLoading.firstTokenStartedAt}
              />
            );
          const pendingToolInfo = getPendingToolInfo(messages);
          const pendingToolName = pendingToolInfo?.toolName ?? null;
          const liveLabel = pendingToolInfo
            ? deriveActionLabel(
                pendingToolInfo.toolName,
                pendingToolInfo.args,
                redact,
                connectorCalls.get(pendingToolInfo.toolCallId),
              )
            : lastApprovedAction
              ? getApprovalTitle(
                  lastApprovedAction,
                  redact,
                  connectorCalls.get(lastApprovedAction.toolCallId),
                )
              : null;
          return (
            <LoadingIndicator
              state={
                modelLoading
                  ? "loading-model"
                  : getLoadingState(
                      messages,
                      hasPendingTool || pendingToolName !== null,
                      isLastAssistant,
                      pendingToolName,
                    )
              }
              action={liveLabel}
              toolName={pendingToolName}
            />
          );
        })()}

      {/* Approval prompt - shown inline at the bottom of the chat */}
      {hasPendingApproval && (
        <InlineApprovalPrompt approval={pendingApprovals[0]} />
      )}
    </scrollbox>
  );
});
