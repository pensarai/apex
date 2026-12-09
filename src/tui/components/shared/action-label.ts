import { isConnectorToolName } from "../../../core/connectors";
import type { PendingApproval } from "../../../core/operator";
import { connectorCallDetails, type Redact, unchanged } from "./connector-call";
import { getToolSummary } from "./tool-registry";

/**
 * Derive a human-readable label for a tool call. Prefers
 * `args.toolCallDescription`, falls back to `getToolSummary`; `redact`
 * removes the session's configured MCP credentials.
 */
export function deriveActionLabel(
  toolName: string,
  args: Record<string, unknown> | undefined,
  redact: Redact = unchanged,
): string {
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
): string {
  return deriveActionLabel(approval.toolName, approval.args, redact);
}

/**
 * What the approval prompt shows for a call. A connector tool shows every
 * argument, so two writes that differ only past the first one (a destination,
 * say) never look the same.
 */
export function getApprovalSummary(
  approval: PendingApproval,
  redact: Redact = unchanged,
): string {
  const args = approval.args ?? {};
  return isConnectorToolName(approval.toolName)
    ? connectorCallDetails(approval.toolName, args, redact)
    : getToolSummary(approval.toolName, args, redact);
}
