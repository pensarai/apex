/**
 * Scope guard — enforces domain-level scoping for tool calls.
 *
 * When a target is configured, all outbound HTTP requests and commands
 * are checked to ensure they only hit allowed domains (hostname match).
 * Endpoint paths are intentionally NOT checked — the guard only restricts
 * the domain, not which paths the agent visits on that domain.
 *
 * An explicit `scopeConstraints.allowedHosts` list is authoritative. Without
 * one, exact hosts are derived from `ctx.target` and `session.targets`.
 * Subdomains are permitted only by an explicit `*.example.com` entry.
 */

import { parseTargetUrl } from "../../util/url";
import type { ResolverSession } from "../http/targetHeaders";
import {
  getRegistrableDomain,
  getSessionAllowedHosts,
  getSessionAllowedPorts,
  getUrlPort,
  isCallbackHost,
  isHostInScope,
} from "../http/targetScope";
import { callbackDomains } from "./backends/callbacks";
import { isObservedHostReachable, type ScopeUse } from "./observedHosts";
import type { ToolContext } from "./types";

export { getRegistrableDomain };

export class ScopeViolationError extends Error {
  constructor(
    public readonly hostname: string,
    public readonly allowedHosts: string[],
    public readonly port?: number,
    public readonly allowedPorts: number[] = [],
  ) {
    super(
      port !== undefined && allowedPorts.length > 0
        ? `Scope violation: port ${port} on "${hostname}" is not in the list of allowed target ports [${allowedPorts.join(", ")}].`
        : `Scope violation: "${hostname}" is not in the list of allowed target domains [${allowedHosts.join(", ")}]. ` +
            `Only exact hosts and explicit wildcard grants are permitted.` +
            (/^[${]/.test(hostname)
              ? " This host is a variable whose value is not known before the command runs. Write the target host in the URL, or assign the variable one literal host in the same script."
              : ""),
    );
    this.name = "ScopeViolationError";
  }
}

// Fold `ctx.target` into the resolver's `targets` view so sub-agent
// commands (where `ctx.target` isn't in `session.targets`) don't get
// classified as out-of-scope and silently dropped from header resolution.
export function resolverSessionFromCtx(ctx: ToolContext): ResolverSession {
  const existing = ctx.session.targets ?? [];
  const targets =
    ctx.target && !existing.includes(ctx.target)
      ? [...existing, ctx.target]
      : existing;
  const domains = callbackDomains(ctx);
  if (targets === existing && domains.length === 0) return ctx.session;
  return {
    ...ctx.session,
    targets,
    ...(domains.length > 0 ? { callbackDomains: domains } : {}),
  };
}

/**
 * Build the set of allowed hostnames from the tool context.
 * Returns an empty array when no scope is configured (= no enforcement).
 */
export function getAllowedHosts(ctx: ToolContext): string[] {
  return getSessionAllowedHosts(resolverSessionFromCtx(ctx));
}

export function getAllowedPorts(ctx: ToolContext): number[] {
  return getSessionAllowedPorts(resolverSessionFromCtx(ctx));
}

/**
 * Check whether `hostname` is within the allowed scope.
 *
 * Matching rules:
 *  - Exact match: `example.com` matches `example.com`
 *  - Subdomain match: `api.example.com` matches allowed `example.com`
 *  - IP addresses: matched exactly (no subdomain logic)
 *  - Case-insensitive on both sides
 */
export function isHostAllowed(
  hostname: string,
  allowedHosts: string[],
): boolean {
  return isHostInScope(hostname, allowedHosts);
}

function strictScope(ctx: ToolContext): boolean {
  return ctx.session.config?.scopeConstraints?.strictScope === true;
}

/**
 * Extract the hostname from a URL string. Returns `null` for unparseable URLs.
 */
export function extractHostname(url: string): string | null {
  const parsed = parseTargetUrl(url);
  return parsed ? parsed.hostname.toLowerCase() : null;
}

/**
 * Assert that a URL targets an allowed domain. Throws `ScopeViolationError`
 * if the hostname is out of scope or the URL is unparseable (fail-closed).
 *
 * No-op when no scope is configured (no target, no allowedHosts).
 */
export function assertUrlInScope(url: string, ctx: ToolContext): void {
  assertUrlHostInScope(url, ctx, () => false);
}

function assertUrlHostInScope(
  url: string,
  ctx: ToolContext,
  alsoReachable: (hostname: string) => boolean,
): void {
  const allowedHosts = getAllowedHosts(ctx);
  const allowedPorts = getAllowedPorts(ctx);
  if (
    allowedHosts.length === 0 &&
    allowedPorts.length === 0 &&
    !strictScope(ctx)
  ) {
    return;
  }

  const hostname = extractHostname(url);
  if (!hostname) {
    throw new ScopeViolationError(url, allowedHosts);
  }

  if (!isHostAllowed(hostname, allowedHosts) && !alsoReachable(hostname)) {
    throw new ScopeViolationError(hostname, allowedHosts);
  }

  const port = getUrlPort(url);
  if (
    allowedPorts.length > 0 &&
    (port === null || !allowedPorts.includes(port))
  ) {
    throw new ScopeViolationError(
      hostname,
      allowedHosts,
      port ?? undefined,
      allowedPorts,
    );
  }
}

/**
 * {@link assertUrlInScope} for a browser navigation. Permits `about:blank`
 * (no network request) and observed hosts on a target's registrable domain
 * when `allowObservedHosts` is enabled.
 */
export function assertBrowserNavigateInScope(
  url: string,
  ctx: ToolContext,
): void {
  if (url.trim().toLowerCase() === "about:blank") return;
  const scope = resolverSessionFromCtx(ctx);
  assertUrlHostInScope(url, ctx, (host) =>
    isObservedHostReachable(host, ctx, scope, "request"),
  );
}

/**
 * {@link assertUrlInScope} for a plain request destination, which may also be
 * one of the session's test domains. Never use it where the URL becomes a
 * target (findings, subagent targets, auth flows): test domains are not.
 */
export function assertRequestInScope(url: string, ctx: ToolContext): void {
  const scope = resolverSessionFromCtx(ctx);
  const hostname = extractHostname(url);
  if (hostname && isCallbackHost(hostname, scope)) return;
  assertUrlHostInScope(url, ctx, (host) =>
    isObservedHostReachable(host, ctx, scope, "request"),
  );
}

/**
 * {@link assertUrlInScope} for a request a PoC makes, which may also go to a
 * host the target's own pages were seen calling.
 */
export function assertPocUrlInScope(url: string, ctx: ToolContext): void {
  const scope = resolverSessionFromCtx(ctx);
  assertUrlHostInScope(url, ctx, (host) =>
    isObservedHostReachable(host, ctx, scope, "poc"),
  );
}

/**
 * Assert that a finding's `endpoint` is within the engagement scope before it
 * enters the shared findings registry. Defense in depth: a routing error must
 * not be able to write infrastructure findings (e.g. against `127.0.0.1`) into
 * the customer registry.
 *
 * Only enforced when the endpoint carries an explicit http(s) authority. Bare
 * paths (e.g. `/api/users`) have no host — they are implicitly the in-scope
 * target — so they are allowed. Throws `ScopeViolationError` for an
 * out-of-scope host. No-op when no scope is configured.
 */
export function assertFindingEndpointInScope(
  endpoint: string,
  ctx: ToolContext,
): void {
  const allowedHosts = getAllowedHosts(ctx);
  const allowedPorts = getAllowedPorts(ctx);
  if (
    allowedHosts.length === 0 &&
    allowedPorts.length === 0 &&
    !strictScope(ctx)
  ) {
    return;
  }

  // Only absolute target URLs name their own host; anything else (a path,
  // "host:port", a scheme-less token) is treated as relative to the in-scope
  // target and left to the existing deterministic target boundary.
  if (!/^(?:https?|snmp):\/\//i.test(endpoint.trim())) return;
  assertUrlInScope(endpoint, ctx);
}

// A host written as one interpolation ($host, ${host}, {host}, {{host}}).
const INTERPOLATED_HOST =
  /^(?:\$(\w+)|\$\{([\w.]+)\}|\{([\w.]+)\}|\{\{([\w.]+)\}\})(?::\d+)?$/;

// A literal host that is the whole assigned value: the statement ends after it.
const LITERAL_HOST_VALUE =
  /^(["']?)([a-z0-9.-]+(?::\d+)?)\1(?=[ \t]*(?:;|$|\r?\n\s*(?:[\w#$"'}]|$)))/i;

// Text before a name that starts a statement, after an optional declaration.
const STATEMENT_START =
  /(?:^|[\n;]|&&|\|\|)[ \t]*(?:(?:export|declare|local|readonly|const|let|var)[ \t]+)?$/;

// `source file` or `. file` can rebind any variable from outside the script.
const SOURCES_A_FILE = /(?:^|[\n;&|])[ \t]*(?:source|\.)[ \t]+\S/;

/**
 * The literal hosts `name` is assigned in `source`, or `null` when the value is
 * only known at run time. Every mention of the name must be an interpolation
 * or a statement assigning a literal host, so a loop variable, a `read`, a
 * command substitution, an assignment inside a comment or an argument, or any
 * other binding leaves it unresolved.
 */
function literalHostsOfVariable(source: string, name: string): string[] | null {
  if (!/^\w+$/.test(name) || SOURCES_A_FILE.test(source)) return null;
  const hosts: string[] = [];
  for (const match of source.matchAll(new RegExp(`\\b${name}\\b`, "g"))) {
    // `$name` and `{name}` read the variable; `/name` is a path segment.
    if (/[${/]/.test(source[match.index - 1] ?? "")) continue;
    const after = source.slice(match.index + name.length);
    const assigned = after.match(/^\s*=(?!=)\s*/);
    const value = assigned && after.slice(assigned[0].length);
    const literal = value?.match(LITERAL_HOST_VALUE);
    if (!literal || !STATEMENT_START.test(source.slice(0, match.index))) {
      return null;
    }
    hosts.push(literal[2]);
  }
  return hosts.length > 0 ? hosts : null;
}

/**
 * The hostnames a URL found in script source names. A host that is a single
 * interpolation resolves to the literal hosts the same source assigns that
 * variable; one that does not resolve is returned as written, so it fails the
 * allow-list. Unopened `}` at the end of the authority, before any port, close
 * interpolations around the URL.
 */
function hostnamesFromSourceUrl(url: string, source: string): string[] {
  const hostnames = (candidates: string[]) =>
    candidates.flatMap((candidate) => extractHostname(candidate) ?? []);
  const match = url.match(/^([a-z]+:\/\/)([^/?#\\]*)/i);
  if (!match) return hostnames([url]);
  const [, scheme, authority] = match;
  const interpolated = authority.match(INTERPOLATED_HOST);
  if (interpolated) {
    const name = interpolated.slice(1).find((group) => group !== undefined);
    const literals = literalHostsOfVariable(source, name ?? "");
    if (!literals) return [authority.replace(/:\d+$/, "")];
    return hostnames(literals.map((literal) => `${scheme}${literal}`));
  }
  const enclosed = authority.match(/^([^{}@]*)\}+(:\d+)?$/);
  if (enclosed) return hostnames([`${scheme}${enclosed[1]}`]);
  return hostnames([url]);
}

const URL_RUN_END = /[\s"'`;|)<>]/;

/**
 * Whether the URL at `start` is a query-string value of another URL in the
 * same quoted string, like `next=` in `"https://a/r?x=1&next=https://b/"`. The
 * regex in {@link extractHostsFromCommand} splits a URL at `&`, which inside
 * quotes is a query separator and not a shell operator. The quotes must stand
 * alone: glued to another word (`""https://…`) they can be empty strings
 * around an unquoted `&`.
 */
function isQueryValueOfQuotedUrl(source: string, start: number): boolean {
  if (source[start - 1] !== "=") return false;
  let runStart = start;
  while (runStart > 0 && !URL_RUN_END.test(source[runStart - 1])) runStart--;
  let runEnd = start;
  while (runEnd < source.length && !URL_RUN_END.test(source[runEnd])) runEnd++;
  const quote = source[runStart - 1];
  if (!quote || !`"'\``.includes(quote) || source[runEnd] !== quote) {
    return false;
  }
  if (/[\w"'`$\\]/.test(source[runStart - 2] ?? "")) return false;
  if (/[\w"'`$]/.test(source[runEnd + 1] ?? "")) return false;
  return /^(?:https?|snmp):\/\/[^?&]*\?/i.test(source.slice(runStart, start));
}

/**
 * Extract URLs and hostnames from a shell command string.
 *
 * Looks for:
 *  - Explicit URLs: http(s)://host... or snmp://host...
 *  - Hostnames after common networking tools (curl, wget, nmap, etc.)
 */
export function extractHostsFromCommand(command: string): string[] {
  const hosts = new Set<string>();

  // 1. Extract explicit URLs
  const urlPattern = /(?:https?|snmp):\/\/[^\s"'`;|&)<>]+/gi;
  for (const match of command.matchAll(urlPattern)) {
    if (isQueryValueOfQuotedUrl(command, match.index)) continue;
    for (const hostname of hostnamesFromSourceUrl(match[0], command)) {
      hosts.add(hostname);
    }
  }

  // 2. Extract hostnames after common networking tools.
  //    Pattern: <tool> [flags...] <hostname-or-url> [more args...]
  //    We look for bare hostnames (not starting with -) after the tool name.
  const networkTools = [
    "curl",
    "wget",
    "nmap",
    "nikto",
    "gobuster",
    "ffuf",
    "sqlmap",
    "hydra",
    "dirb",
    "wfuzz",
    "nc",
    "ncat",
    "netcat",
    "openssl",
    "sslscan",
    "testssl",
    "masscan",
    "dig",
    "host",
    "whois",
    "ping",
    "traceroute",
    "ssh",
    "telnet",
    "nuclei",
    "httpx",
    "subfinder",
    "amass",
    "feroxbuster",
    "snmpget",
    "snmpwalk",
    "snmpset",
  ];

  const toolPattern = new RegExp(
    `(?:^|[;&|]|\\$\\()\\s*(?:sudo\\s+)?(?:timeout\\s+\\S+\\s+)?` +
      `(${networkTools.join("|")})\\s+` +
      `((?:'[^']*'|"[^"]*"|[^;&|])+)`,
    "gi",
  );

  // Flags whose next token is a non-host value (file path, script name,
  // wordlist, output file, etc.) and should be skipped during extraction.
  const flagsWithValueArg = new Set([
    "-o",
    "-oN",
    "-oX",
    "-oG",
    "-oA",
    "--output",
    "-w",
    "--wordlist",
    "--script",
    "-iL",
    "-iR",
    "--excludefile",
    "--exclude",
    "-e",
    "--extensions",
    "-x",
    "-b",
    "--cookie",
    "-d",
    "--data",
    "-H",
    "--header",
    "-A",
    "--user-agent",
    "-T",
    "--upload-file",
    "-F",
    "--form",
    "-u",
    "--user",
    "--proxy",
    "-L",
    "--log",
    "--rate",
    "-t",
    "--threads",
    "-c",
    "--config",
    "-r",
    "--report",
    "-D",
    "--delay",
    "--timeout",
  ]);

  const snmpValueFlags = new Set([
    "-v",
    "-c",
    "-l",
    "-u",
    "-a",
    "-A",
    "-x",
    "-X",
    "-e",
    "-E",
    "-t",
    "-r",
    "-m",
    "-M",
    "-n",
    "-Z",
    "-D",
  ]);
  const snmpSwitchFlags = new Set(["-d", "-h", "-H", "-V", "-Cc"]);

  function literalShellWords(args: string): string[] | null {
    const words: string[] = [];
    let word = "";
    let quote: "'" | '"' | null = null;
    let started = false;
    for (const char of args) {
      if (quote !== "'" && (char === "$" || char === "`" || char === "\\")) {
        return null;
      }
      if (quote) {
        if (char === quote) quote = null;
        else word += char;
      } else if (char === "'" || char === '"') {
        quote = char;
        started = true;
      } else if (/\s/.test(char)) {
        if (started) words.push(word);
        word = "";
        started = false;
      } else {
        word += char;
        started = true;
      }
    }
    if (quote) return null;
    if (started) words.push(word);
    return words;
  }

  function snmpDestination(args: string): string | null {
    const tokens = literalShellWords(args);
    if (!tokens) return null;
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i];
      if (token === "--") continue;
      if (snmpValueFlags.has(token)) {
        if (tokens[++i] === undefined) return null;
        continue;
      }
      if (snmpSwitchFlags.has(token) || /^-O[A-Za-z]+$/.test(token)) {
        continue;
      }
      if (token.startsWith("-")) {
        if (
          [...snmpValueFlags].some(
            (flag) => token.startsWith(flag) && token.length > flag.length,
          )
        ) {
          continue;
        }
        return null;
      }

      const destination = token.replace(/^udp:/i, "");
      if (/^snmp:\/\//i.test(destination)) {
        return extractHostname(destination);
      }
      return (
        destination
          .match(
            /^([a-zA-Z0-9][-a-zA-Z0-9.]*\.[a-zA-Z]{2,}|(?:\d{1,3}\.){3}\d{1,3})(?::\d+)?$/,
          )?.[1]
          ?.toLowerCase() ?? null
      );
    }
    return null;
  }

  for (const match of command.matchAll(toolPattern)) {
    const toolName = match[1].toLowerCase();
    const isSnmpTool = /^(?:snmpget|snmpwalk|snmpset)$/.test(toolName);
    const argsStr = match[2];
    if (isSnmpTool) {
      hosts.add(snmpDestination(argsStr) ?? "<unknown SNMP destination>");
      continue;
    }
    const tokens = argsStr.split(/\s+/);
    let skipNext = false;
    for (const token of tokens) {
      if (!token) continue;

      if (skipNext) {
        skipNext = false;
        continue;
      }

      // Check if this flag takes a value argument (skip the next token)
      if (token.startsWith("-")) {
        // Handle --flag=value (no skip needed, value is attached)
        if (!token.includes("=") && flagsWithValueArg.has(token)) {
          skipNext = true;
        }
        continue;
      }
      if (token.startsWith("/")) continue;

      // Could be a URL
      if (token.match(/^(?:https?|snmp):\/\//i)) {
        for (const h of hostnamesFromSourceUrl(token, command)) hosts.add(h);
        continue;
      }

      // Could be a hostname or IP (with optional :port)
      const hostPortMatch = token.match(
        /^([a-zA-Z0-9][-a-zA-Z0-9.]*\.[a-zA-Z]{2,}|(?:\d{1,3}\.){3}\d{1,3})(?::(\d+))?$/,
      );
      if (hostPortMatch) {
        hosts.add(hostPortMatch[1].toLowerCase());
      }
    }
  }

  return [...hosts];
}

/**
 * Assert that a shell command only targets allowed domains.
 *
 * Extracts hostnames from the command string and checks each against
 * the scope. Throws `ScopeViolationError` on the first violation.
 *
 * No-op when no scope is configured.
 */
export function assertCommandInScope(
  command: string,
  ctx: ToolContext,
  use: ScopeUse = "request",
): void {
  const allowedHosts = getAllowedHosts(ctx);
  if (allowedHosts.length === 0 && !strictScope(ctx)) return;

  const commandHosts = extractHostsFromCommand(command);
  const scope = resolverSessionFromCtx(ctx);

  for (const hostname of commandHosts) {
    // Test domains appear in payloads (and self-checks) without being targets.
    if (isCallbackHost(hostname, scope)) continue;
    if (isHostAllowed(hostname, allowedHosts)) continue;
    if (!isObservedHostReachable(hostname, ctx, scope, use)) {
      throw new ScopeViolationError(hostname, allowedHosts);
    }
  }
}
