/** Removes configured credentials from display text. */
export type Redact = (text: string) => string;
export const unchanged: Redact = (text) => text;

const VALUE_CHARS = 80;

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
  return text.length > VALUE_CHARS
    ? `${text.slice(0, VALUE_CHARS - 1)}…`
    : text;
}
