import { createHash } from "node:crypto";
import { obfuscate } from "../../../core/obfuscation";
import { extractStreamableContent } from "./message-utils";

/** Removes configured credentials from display text. */
export type Redact = (text: string) => string;
export const unchanged: Redact = (text) => text;

/**
 * Everything a person can see of one connector call, redacted once when the
 * call is made. Every surface and a restored session render only this, never
 * the call's arguments, so a later config can't show what this one hid.
 */
export interface ConnectorCallSnapshot {
  toolName: string;
  description?: string;
  /** Each argument's name and its value as JSON, redacted but not shortened. */
  args: [name: string, value: string][];
  /** The streamed content's complete lines, while the call streams. */
  preview?: string[];
}

const VALUE_HEAD_CHARS = 48;
const VALUE_TAIL_CHARS = 16;
// Shorter values of a credential-named argument aren't hunted for elsewhere.
const OWN_CREDENTIAL_MIN_CHARS = 4;
const HIDDEN = "[redacted]";
// An authorization value's scheme; its token is hidden on its own too.
const AUTH_SCHEME =
  /^(?:bearer|basic|token|digest|negotiate|ntlm|dpop)\s+(.+)$/i;

// Compared without case, "-" or "_". "key" alone never matches, so a
// destination such as projectKey stays visible.
const CREDENTIAL_NAME =
  /token|secret|password|passwd|credential|auth|cookie|session|apikey|privatekey/;
// Keys that name the entry of a {name, value} pair, such as a header list.
const PAIR_NAME_KEYS = ["name", "key", "header"] as const;

function isAuthorizationName(name: unknown): boolean {
  return typeof name === "string" && /authorization/i.test(name);
}

function isCredentialName(name: string): boolean {
  return CREDENTIAL_NAME.test(name.toLowerCase().replace(/[-_]/g, ""));
}

/** Whether `value` is a pair such as {name: "Authorization", value: …}. */
function isCredentialPair(value: object): boolean {
  if (Array.isArray(value) || !("value" in value)) return false;
  const record = value as Record<string, unknown>;
  return PAIR_NAME_KEYS.some((key) => {
    const name = record[key];
    return typeof name === "string" && isCredentialName(name);
  });
}

/**
 * Builds a call's snapshot. Configured credentials, and every value the call
 * itself sends under a credential name, are removed from every field. While
 * `streaming`, the last argument may still be cut short, so it is left out,
 * and so is the preview's unfinished last line.
 */
export function connectorCallSnapshot(
  toolName: string,
  args: Record<string, unknown>,
  redact: Redact,
  { streaming = false }: { streaming?: boolean } = {},
): ConnectorCallSnapshot {
  // Each value also as configured redaction leaves it, in case the two overlap.
  const own = ownCredentials(args)
    .flatMap((value) => [value, redact(value)])
    .sort((a, b) => b.length - a.length);
  const hide: Redact = (text) =>
    own.reduce(
      (out, value) => out.replaceAll(value, () => HIDDEN),
      redact(text),
    );
  const entries = Object.entries(args);
  const settled = streaming ? entries.slice(0, -1) : entries;
  const snapshot: ConnectorCallSnapshot = {
    toolName,
    args: settled
      .filter(([name]) => name !== "toolCallDescription")
      .map(([name, value]) => [hide(name), argValue(name, value, hide)]),
  };
  const description = settled.find(
    ([name]) => name === "toolCallDescription",
  )?.[1];
  if (typeof description === "string" && description.trim().length > 0) {
    snapshot.description = hide(description.trim());
  }
  const content = streaming ? extractStreamableContent(args) : null;
  if (content?.includes("\n")) {
    snapshot.preview = hide(content.slice(0, content.lastIndexOf("\n"))).split(
      "\n",
    );
  }
  return snapshot;
}

/** Values sent under a credential name anywhere in `args`. */
function ownCredentials(args: Record<string, unknown>): string[] {
  const found = new Set<string>();
  // An Authorization value's token is hidden after any scheme; any other
  // credential's only after a known scheme, so a multiword password can't
  // hide part of a destination.
  const collect = (value: unknown, authorization: boolean): void => {
    if (typeof value === "string" || typeof value === "number") {
      const text = String(value).trim();
      found.add(text);
      const token = authorization
        ? /^\S+\s+(.+)$/.exec(text)?.[1]
        : AUTH_SCHEME.exec(text)?.[1];
      if (token) found.add(token.trim());
    } else if (value && typeof value === "object") {
      for (const inner of Object.values(value)) collect(inner, authorization);
    }
  };
  const walk = (value: unknown): void => {
    if (!value || typeof value !== "object") return;
    if (isCredentialPair(value)) {
      const { value: sent, ...names } = value as Record<string, unknown>;
      collect(sent, Object.values(names).some(isAuthorizationName));
    }
    for (const [name, inner] of Object.entries(value)) {
      if (!Array.isArray(value) && isCredentialName(name)) {
        collect(inner, isAuthorizationName(name));
      } else walk(inner);
    }
  };
  walk(args);
  return [...found].filter((value) => value.length >= OWN_CREDENTIAL_MIN_CHARS);
}

function argValue(name: string, value: unknown, hide: Redact): string {
  if (isCredentialName(name)) return HIDDEN;
  // Strings and numbers are redacted before JSON escaping can split a credential.
  return hide(
    JSON.stringify(value, (key, inner) => {
      if (key && isCredentialName(key)) return HIDDEN;
      if (typeof inner === "string") return hide(inner);
      if (typeof inner === "number") {
        const text = String(inner);
        return hide(text) === text ? inner : hide(text);
      }
      if (inner && typeof inner === "object" && isCredentialPair(inner)) {
        return { ...inner, value: HIDDEN };
      }
      return inner;
    }) ?? String(value),
  );
}

/**
 * The call's one-line label: the tool row, the live status, the subagent
 * hub, the approval title and the approved-action label. Without a snapshot
 * (a session saved before there were any) only the tool name shows.
 */
export function connectorCallTitle(
  toolName: string,
  snapshot: ConnectorCallSnapshot | undefined,
): string {
  if (!snapshot) return toolName;
  if (snapshot.description) return obfuscate(snapshot.description);
  const [first] = shownArgs(snapshot);
  return first ? `${toolName} ${first}` : toolName;
}

/** Every argument, so two calls that differ anywhere never look the same. */
export function connectorCallDetails(
  toolName: string,
  snapshot: ConnectorCallSnapshot | undefined,
): string {
  return [toolName, ...(snapshot ? shownArgs(snapshot) : [])].join(" ");
}

/** Obfuscated before shortening, so a cut never leaves part of a match. */
function shownArgs(snapshot: ConnectorCallSnapshot): string[] {
  return snapshot.args.map(
    ([name, value]) => `${obfuscate(name)}=${elide(obfuscate(value))}`,
  );
}

/**
 * A long value keeps its start and end, its length and a hash of the whole
 * shown text, so two values that differ only in the middle still differ.
 */
function elide(text: string): string {
  if (text.length <= VALUE_HEAD_CHARS + VALUE_TAIL_CHARS + 1) return text;
  const hash = createHash("sha256").update(text).digest("hex").slice(0, 8);
  return `${text.slice(0, VALUE_HEAD_CHARS)}…${text.slice(-VALUE_TAIL_CHARS)} (${text.length} chars, #${hash})`;
}
