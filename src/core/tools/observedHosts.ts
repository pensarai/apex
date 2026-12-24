import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { getDomain } from "tldts";
import { parseTargetUrl } from "../../util/url";
import {
  getSessionAllowedPorts,
  getUrlPort,
  isUrlInSessionScope,
  type TargetScope,
} from "../http/targetScope";
import type { ObservedRequest } from "./backends/types";
import type { ToolContext } from "./types";

const MAX_OBSERVED_HOSTS = 200;

/** What a scope check is for: any request, or a PoC attached to a finding. */
export type ScopeUse = "request" | "poc";

/** Whether the session opted in to treating hosts its targets call as reachable. */
export function observedHostsEnabled(ctx: ToolContext): boolean {
  return ctx.session.config?.scopeConstraints?.allowObservedHosts === true;
}

function storePath(ctx: ToolContext): string {
  return join(ctx.session.rootPath, "observed-hosts.json");
}

function normalizeHost(hostname: string): string {
  return hostname.toLowerCase().replace(/\.$/, "");
}

/** Hosts an in-scope page of this session called from the browser. */
export function readObservedHosts(ctx: ToolContext): string[] {
  try {
    const parsed: unknown = JSON.parse(readFileSync(storePath(ctx), "utf-8"));
    return Array.isArray(parsed)
      ? parsed.filter((host): host is string => typeof host === "string")
      : [];
  } catch {
    return [];
  }
}

/** Keeps the request hosts whose calling page is in scope; the rest are dropped. */
export function recordObservedRequests(
  requests: ReadonlyArray<ObservedRequest>,
  ctx: ToolContext,
  scope: TargetScope,
): void {
  const known = readObservedHosts(ctx);
  const hosts = new Set(known);
  for (const { url, pageUrl, isRedirect } of requests) {
    if (hosts.size >= MAX_OBSERVED_HOSTS) break;
    if (!isUrlInSessionScope(pageUrl, scope)) continue;
    const parsed = parseTargetUrl(url);
    if (!parsed) continue;
    if (isRedirect && !sharesTargetDomain(parsed.hostname, scope)) continue;
    hosts.add(normalizeHost(parsed.hostname));
  }
  if (hosts.size === known.length) return;
  mkdirSync(ctx.session.rootPath, { recursive: true });
  writeFileSync(storePath(ctx), JSON.stringify([...hosts]));
}

/** Records a redirect destination when `fromUrl` is in scope and `toUrl` shares a target's registrable domain. */
export function recordObservedRedirect(
  fromUrl: string,
  toUrl: string,
  ctx: ToolContext,
  scope: TargetScope,
): void {
  if (!observedHostsEnabled(ctx)) return;
  recordObservedRequests(
    [{ url: toUrl, pageUrl: fromUrl, isRedirect: true }],
    ctx,
    scope,
  );
}

// Private suffixes count, so two tenants of one hosting domain stay separate.
function registrableDomain(hostname: string): string {
  const host = normalizeHost(hostname);
  return getDomain(host, { allowPrivateDomains: true }) ?? host;
}

function sharesTargetDomain(hostname: string, scope: TargetScope): boolean {
  const domain = registrableDomain(hostname);
  return (scope.targets ?? []).some((target) => {
    const parsed = parseTargetUrl(target);
    return parsed !== null && registrableDomain(parsed.hostname) === domain;
  });
}

/**
 * Whether an observed host may be reached. A host on a target's registrable
 * domain is reachable by any request; any other observed host only by a PoC,
 * which replays what the target's own page already sent there.
 */
export function isObservedHostReachable(
  hostname: string,
  ctx: ToolContext,
  scope: TargetScope,
  use: ScopeUse,
): boolean {
  if (!observedHostsEnabled(ctx)) return false;
  const host = normalizeHost(hostname);
  if (!readObservedHosts(ctx).includes(host)) return false;
  return use === "poc" || sharesTargetDomain(host, scope);
}

/** {@link isObservedHostReachable} for a URL, on a port the scope allows. */
export function isObservedUrlReachable(
  url: string,
  ctx: ToolContext,
  scope: TargetScope,
  use: ScopeUse,
): boolean {
  const parsed = parseTargetUrl(url);
  if (!parsed || !isObservedHostReachable(parsed.hostname, ctx, scope, use)) {
    return false;
  }
  const allowedPorts = getSessionAllowedPorts(scope);
  const port = getUrlPort(url);
  return (
    allowedPorts.length === 0 || (port !== null && allowedPorts.includes(port))
  );
}
