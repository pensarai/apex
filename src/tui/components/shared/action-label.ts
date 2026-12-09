import { isConnectorToolName } from "../../../core/connectors";
import type { PendingApproval } from "../../../core/operator";
import { getToolSummary } from "./tool-registry";

/** Derive a human-readable label for a tool call. Prefers `args.toolCallDescription`, falls back to `getToolSummary`. */
export function deriveActionLabel(
  toolName: string,
  args: Record<string, unknown> | undefined,
): string {
  const description = args?.toolCallDescription;
  if (typeof description === "string" && description.trim().length > 0) {
    return description.trim();
  }
  return getToolSummary(toolName, args ?? {});
}

export function deriveApprovedActionLabel(approval: PendingApproval): string {
  return deriveActionLabel(approval.toolName, approval.args);
}

const APPROVAL_VALUE_CHARS = 80;

/** Removes configured credentials from approval text. */
type Redact = (text: string) => string;
const unchanged: Redact = (text) => text;

// Exact names, compared without case, "-" or "_": a name that merely
// contains "key" (projectKey) is a destination the user must see.
const CREDENTIAL_NAMES = new Set([
  "token",
  "accesstoken",
  "refreshtoken",
  "idtoken",
  "authtoken",
  "apitoken",
  "bearertoken",
  "sessiontoken",
  "password",
  "passwd",
  "secret",
  "clientsecret",
  "apikey",
  "xapikey",
  "privatekey",
  "authorization",
  "proxyauthorization",
  "cookie",
  "setcookie",
]);

function isCredentialName(name: string): boolean {
  return CREDENTIAL_NAMES.has(name.toLowerCase().replace(/[-_]/g, ""));
}

/**
 * The approval prompt's title. A connector tool's never shows a credential:
 * its description is redacted, and without one it shows its first argument
 * the way the summary does.
 */
export function getApprovalTitle(
  approval: PendingApproval,
  redact: Redact = unchanged,
): string {
  if (!isConnectorToolName(approval.toolName)) {
    return redact(deriveApprovedActionLabel(approval));
  }
  const description = approval.args?.toolCallDescription;
  if (typeof description === "string" && description.trim().length > 0) {
    return redact(description.trim());
  }
  const [first] = connectorArgs(approval.args ?? {}, redact);
  return first ? `${approval.toolName} ${first}` : approval.toolName;
}

/**
 * What the approval prompt shows for a call. A connector tool shows every
 * argument, so two writes that differ only past the first one (a destination,
 * say) never look the same; credentials are hidden and long values are cut.
 */
export function getApprovalSummary(
  approval: PendingApproval,
  redact: Redact = unchanged,
): string {
  const args = approval.args ?? {};
  if (!isConnectorToolName(approval.toolName)) {
    return redact(getToolSummary(approval.toolName, args));
  }
  return [approval.toolName, ...connectorArgs(args, redact)].join(" ");
}

function connectorArgs(
  args: Record<string, unknown>,
  redact: Redact,
): string[] {
  return Object.entries(args)
    .filter(([name]) => name !== "toolCallDescription")
    .map(
      ([name, value]) =>
        `${redact(name)}=${approvalValue(name, value, redact)}`,
    );
}

function approvalValue(name: string, value: unknown, redact: Redact): string {
  // Strings are redacted before JSON escaping can split a credential.
  const text = isCredentialName(name)
    ? "[redacted]"
    : redact(
        JSON.stringify(value, (key, inner) =>
          key && isCredentialName(key)
            ? "[redacted]"
            : typeof inner === "string"
              ? redact(inner)
              : inner,
        ) ?? String(value),
      );
  return text.length > APPROVAL_VALUE_CHARS
    ? `${text.slice(0, APPROVAL_VALUE_CHARS - 1)}…`
    : text;
}
