/**
 * Tool Renderer Component
 *
 * Unified tool display component for both operator and chat views.
 * Handles pending spinner, completion status, expandable output.
 */

import { memo, useState } from "react";
import { isConnectorToolName } from "../../../core/connectors";
import { useConnectorCalls } from "../../context/connector-calls";
import { useSessionMcpServers } from "../../context/connectors";
import { useObfuscation } from "../../context/obfuscation";
import { useTheme } from "../../theme";
import type { DisplayMessage } from "../agent-display";
import { ShiningText } from "../loaders";
import { CompactingIcon } from "./compacting-icon";
import { PentestWorkflowDisplay } from "./pentest-workflow-display";
import { getResultSummary, type ResultSummary } from "./result-registry";
import { getToolDisplayLabel } from "./tool-registry";
import { isToolMessage } from "./type-guards";

const TOOLS_WITH_LOG_WINDOW = new Set([
  "execute_command",
  "run_attack_surface",
  "spawn_coding_agent",
  "spawn_pentest_swarm",
  "spawn_pentest_agent",
  "run_pentest_workflow",
  "delegate_to_auth_subagent",
  "create_file",
  "update_file",
  "document_vulnerability",
]);

interface ToolRendererProps {
  message: DisplayMessage;
  verbose?: boolean;
  expandedLogs?: boolean;
}

/**
 * Tool Renderer - displays tool calls with status, spinner, and results.
 */
export const ToolRenderer = memo(function ToolRenderer({
  message,
  verbose = false,
  expandedLogs = false,
}: ToolRendererProps) {
  const { colors } = useTheme();
  // Subscribe so the result summary's `content`-prop StyledText
  // (precomputed in `result-registry.ts`) re-runs when `/obfuscate`
  // toggles. Plain string children are handled centrally by the
  // TextNodeRenderable patch and don't require this subscription.
  useObfuscation();
  const { redact } = useSessionMcpServers();
  const connectorCalls = useConnectorCalls();
  const [showOutput, setShowOutput] = useState(false);

  // Type guard ensures we have a tool message
  if (!isToolMessage(message)) {
    return null;
  }

  // Pentest workflow gets its own unified display component
  if (message.workflowData) {
    const wfPending =
      message.status === "pending" || message.status === "streaming";
    return (
      <PentestWorkflowDisplay
        workflowData={message.workflowData}
        isPending={wfPending}
        expandedLogs={expandedLogs}
      />
    );
  }

  const isStreaming = message.status === "streaming";
  const isPending = message.status === "pending" || isStreaming;
  const isCompleted = message.status === "completed";
  const isError = message.status === "error";
  const { toolName, result } = message;
  // A connector call shows only its snapshot, never its arguments.
  const isConnector = isConnectorToolName(toolName);
  const connectorCall = isConnector
    ? connectorCalls.get(message.toolCallId)
    : undefined;
  const args = isConnector ? {} : (message.args ?? {});
  const logs = isConnector ? connectorCall?.preview : message.logs;
  const isCompacting = toolName === "summarize_conversation";

  const summary =
    isCompacting && isCompleted
      ? "Context compacted"
      : getToolDisplayLabel(toolName, args, {
          preferDescription: isPending,
          redact,
          connectorCall,
        });

  // For execute_command, extract both description and command so we can show
  // both. Strings flow into `<text>` children, so the centralised
  // `TextNodeRenderable` patch (src/tui/obfuscation/patch.ts) handles
  // redaction transparently.
  const execDescription =
    toolName === "execute_command" &&
    typeof args.toolCallDescription === "string" &&
    args.toolCallDescription.trim().length > 0
      ? args.toolCallDescription.trim()
      : null;
  const execCommand =
    toolName === "execute_command" && typeof args.command === "string"
      ? args.command.split("\n")[0]
      : null;
  const execCommandDisplay = execCommand
    ? execCommand.length > 80
      ? `$ ${execCommand.slice(0, 80)}…`
      : `$ ${execCommand}`
    : null;

  // Get result summary for completed tools
  const resultDisplay: ResultSummary | null =
    isCompleted && isCompacting
      ? null
      : isCompleted || isError
        ? getResultSummary(result, toolName, args, colors)
        : null;

  // Determine border color based on status
  const borderColor = isError
    ? colors.error
    : isPending
      ? colors.warning
      : colors.info;

  return (
    <box flexDirection="row" marginTop={0}>
      {/* Left border - distinguishes tool calls from assistant text */}
      <text fg={borderColor}>{"  │ "}</text>

      <box flexDirection="column">
        {/* Tool header line */}
        <box flexDirection="row" gap={1}>
          {isPending ? (
            isCompacting ? (
              <>
                <CompactingIcon fg={colors.primary} />
                <text fg={colors.info}>{summary}</text>
              </>
            ) : (
              <ShiningText text={summary} fg={colors.warning} />
            )
          ) : (
            <>
              <text fg={isError ? colors.error : colors.success}>
                {isError ? "✗" : "✓"}
              </text>
              <text fg={colors.info}>{execDescription || summary}</text>
            </>
          )}
        </box>
        {/* Show command underneath description for execute_command */}
        {execDescription && execCommandDisplay && (
          <box marginLeft={2}>
            <text fg={colors.textMuted}>{execCommandDisplay}</text>
          </box>
        )}

        {/* Log window for tools with streaming output */}
        {isPending &&
          TOOLS_WITH_LOG_WINDOW.has(toolName) &&
          logs &&
          logs.length > 0 && (
            <box flexDirection="column" marginLeft={0} marginTop={0}>
              <text fg={colors.textMuted}>{"  ┌─"}</text>
              <box marginLeft={0}>
                <text fg={colors.textMuted}>
                  {"  │ "}
                  {(expandedLogs ? logs : logs.slice(-15)).join("\n  │ ")}
                </text>
              </box>
              <text fg={colors.textMuted}>{"  └─"}</text>
            </box>
          )}

        {/* Streaming logs for other pending tools */}
        {isPending &&
          !TOOLS_WITH_LOG_WINDOW.has(toolName) &&
          logs &&
          logs.length > 0 && (
            <box marginLeft={2}>
              <text fg={colors.textMuted}>
                {expandedLogs ? logs.join("\n") : logs.slice(-2).join("\n")}
              </text>
            </box>
          )}

        {/* Result display for completed tools */}
        {(isCompleted || isError) && resultDisplay && (
          <box flexDirection="column" marginLeft={2}>
            {/* Label + indicator */}
            <box flexDirection="row" gap={1}>
              <text
                fg={resultDisplay.isError ? colors.error : colors.textMuted}
              >
                {resultDisplay.isError ? "✗" : "→"}
              </text>
              {resultDisplay.styledText ? (
                resultDisplay.label ? (
                  <text fg={colors.textMuted}>{resultDisplay.label}</text>
                ) : null
              ) : (
                <text fg={resultDisplay.isError ? colors.error : colors.text}>
                  {resultDisplay.text}
                </text>
              )}
              {resultDisplay.hint && (
                <text fg={colors.textMuted}>{resultDisplay.hint}</text>
              )}
            </box>

            {/* Syntax-highlighted code preview */}
            {resultDisplay.styledText && (
              <text content={resultDisplay.styledText} />
            )}

            {/* Expandable output */}
            {resultDisplay.fullText && (verbose || showOutput) && (
              <box
                marginTop={0}
                onMouseDown={(e) => {
                  e.stopPropagation();
                  setShowOutput(!showOutput);
                }}
              >
                <text fg={colors.textMuted}>
                  {showOutput ? "▼ output" : "▶ output"}
                </text>
                {showOutput && (
                  <box marginLeft={2} marginTop={0}>
                    <text fg={colors.textMuted}>{resultDisplay.fullText}</text>
                  </box>
                )}
              </box>
            )}
          </box>
        )}
      </box>
    </box>
  );
});
