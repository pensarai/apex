import { createHash } from "node:crypto";

/** Removes configured credentials from display text. */
export type Redact = (text: string) => string;
export const unchanged: Redact = (text) => text;

const VALUE_HEAD_CHARS = 48;
const VALUE_TAIL_CHARS = 16;

// Compared without case, "-" or "_". "key" alone never matches, so a
// destination such as projectKey stays visible.
const CREDENTIAL_NAME =
  /token|secret|password|passwd|credential|auth|cookie|session|apikey|privatekey/;

function isCredentialName(name: string): boolean {
  return CREDENTIAL_NAME.test(name.toLowerCase().replace(/[-_]/g, ""));
}

/**
 * How a person sees a connector tool call: the tool row, the live label, the
 * approval title and details and the approved-action label all come from
 * here, so no surface shows a value another hides.
 */
export function connectorCallTitle(
  toolName: string,
  args: Record<string, unknown>,
  redact: Redact,
): string {
  const [first] = connectorArgs(args, redact);
  return first ? `${toolName} ${first}` : toolName;
}

/** Every argument, so two calls that differ anywhere never look the same. */
export function connectorCallDetails(
  toolName: string,
  args: Record<string, unknown>,
  redact: Redact,
): string {
  return [toolName, ...connectorArgs(args, redact)].join(" ");
}

function connectorArgs(
  args: Record<string, unknown>,
  redact: Redact,
): string[] {
  return Object.entries(args)
    .filter(([name]) => name !== "toolCallDescription")
    .map(([name, value]) => `${redact(name)}=${argValue(name, value, redact)}`);
}

function argValue(name: string, value: unknown, redact: Redact): string {
  if (isCredentialName(name)) return "[redacted]";
  // Strings and numbers are redacted before JSON escaping can split a credential.
  const text = redact(
    JSON.stringify(value, (key, inner) =>
      key && isCredentialName(key)
        ? "[redacted]"
        : typeof inner === "string"
          ? redact(inner)
          : typeof inner === "number" && redact(String(inner)) !== String(inner)
            ? redact(String(inner))
            : inner,
    ) ?? String(value),
  );
  return elide(text);
}

/**
 * A long value keeps its start and end, its length and a hash of the whole
 * (redacted) text, so two values that differ only in the middle still differ.
 */
function elide(text: string): string {
  if (text.length <= VALUE_HEAD_CHARS + VALUE_TAIL_CHARS + 1) return text;
  const hash = createHash("sha256").update(text).digest("hex").slice(0, 8);
  return `${text.slice(0, VALUE_HEAD_CHARS)}…${text.slice(-VALUE_TAIL_CHARS)} (${text.length} chars, #${hash})`;
}
