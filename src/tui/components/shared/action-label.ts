import { isConnectorToolName } from "../../../core/connectors";
import type { PendingApproval } from "../../../core/operator";
import {
  type ConnectorCallSnapshot,
  connectorCallDetails,
  connectorCallTitle,
  type Redact,
  unchanged,
} from "./connector-call";
import { getToolSummary } from "./tool-registry";

/**
 * Derive a human-readable label for a tool call. Prefers
 * `args.toolCallDescription`, falls back to `getToolSummary`; `redact`
 * removes the session's configured MCP credentials. A connector call shows
 * only its snapshot.
 */
export function deriveActionLabel(
  toolName: string,
  args: Record<string, unknown> | undefined,
  redact: Redact = unchanged,
  connectorCall?: ConnectorCallSnapshot,
): string {
  if (isConnectorToolName(toolName)) {
    return connectorCallTitle(toolName, connectorCall);
  }
  const description = args?.toolCallDescription;
  if (typeof description === "string" && description.trim().length > 0) {
    return redact(description.trim());
  }
  return getToolSummary(toolName, args ?? {}, redact);
}

export function deriveApprovedActionLabel(approval: PendingApproval): string {
  return deriveActionLabel(approval.toolName, approval.args);
}

/** The approval prompt's title: the same label the tool row shows. */
export function getApprovalTitle(
  approval: PendingApproval,
  redact: Redact = unchanged,
  connectorCall?: ConnectorCallSnapshot,
): string {
  return deriveActionLabel(
    approval.toolName,
    approval.args,
    redact,
    connectorCall,
  );
}

/**
 * What the approval prompt shows for a call. A connector tool shows every
 * argument, so two writes that differ only past the first one (a destination,
 * say) never look the same.
 */
export function getApprovalSummary(
  approval: PendingApproval,
  redact: Redact = unchanged,
  connectorCall?: ConnectorCallSnapshot,
): string {
  return isConnectorToolName(approval.toolName)
    ? connectorCallDetails(approval.toolName, connectorCall)
    : getToolSummary(approval.toolName, approval.args ?? {}, redact);
}
