/**
 * Tool policy hook: deterministic code at the exec
 * boundary, consulted before every backend call. It composes today's
 * engagement-scope checks (`assertCommandInScope` / `assertUrlInScope`) and the
 * destructive-action block (`assertCommandActionAllowed` /
 * `assertHttpActionAllowed`) — the same logic, called, not duplicated. Hosts
 * inject a policy; scope is never model discretion.
 */

import {
  assertCommandActionAllowed,
  assertHttpActionAllowed,
  DestructiveActionError,
} from "../destructiveGuard";
import {
  assertCommandDisallowedActionAllowed,
  assertHttpDisallowedActionAllowed,
  DisallowedActionError,
} from "../disallowedActionsGuard";
import {
  assertCommandInScope,
  assertRequestInScope,
  assertUrlInScope,
  ScopeViolationError,
} from "../scopeGuard";
import type { ToolContext } from "../types";

export type BackendName =
  | "fs"
  | "command"
  | "http"
  | "browser"
  | "inbox"
  | "desktop";

export type PolicyDecision = { allow: true } | { allow: false; reason: string };

export interface ToolPolicyCall {
  backend: BackendName;
  op: string;
  args: unknown;
  ctx: ToolContext;
}

export interface ToolPolicy {
  beforeCall(call: ToolPolicyCall): PolicyDecision | Promise<PolicyDecision>;
}

/** Raised by a backend when {@link ToolPolicy.beforeCall} denies a call. */
export class ToolPolicyDeniedError extends Error {
  constructor(
    public readonly backend: BackendName,
    public readonly op: string,
    public readonly reason: string,
  ) {
    super(reason);
    this.name = "ToolPolicyDeniedError";
  }
}

interface CommandPolicyArgs {
  command: string;
}

interface HttpPolicyArgs {
  method: string;
  url: string;
  body?: string;
  headers?: Record<string, string>;
  extract?: "readability";
  fetchToken?: string;
}

interface BrowserNavigatePolicyArgs {
  url: string;
}

interface BrowserNavigatePolicyArgs {
  url: string;
}

const ALLOW: PolicyDecision = { allow: true };

/**
 * The default policy: engagement scope + destructive-action block, exactly as
 * `execute_command` / `http_request` enforce them today. Both guards are
 * no-ops when nothing is configured (no target → no scope; destructive testing
 * authorized → no block), so unscoped local runs are unaffected.
 */
export const defaultPolicy: ToolPolicy = {
  beforeCall(call: ToolPolicyCall): PolicyDecision {
    const { ctx } = call;

    if (call.backend === "command" && call.op === "run") {
      const { command } = call.args as CommandPolicyArgs;
      try {
        assertCommandInScope(command, ctx);
        assertCommandDisallowedActionAllowed(command, ctx);
        assertCommandActionAllowed(command, ctx);
      } catch (e) {
        if (
          e instanceof ScopeViolationError ||
          e instanceof DestructiveActionError ||
          e instanceof DisallowedActionError
        ) {
          return { allow: false, reason: e.message };
        }
        throw e;
      }
      return ALLOW;
    }

    if (call.backend === "http" && call.op === "request") {
      const { method, url, body, headers, extract, fetchToken } =
        call.args as HttpPolicyArgs;
      try {
        if (!(extract === "readability" && fetchToken)) {
          assertRequestInScope(url, ctx);
        }
        assertHttpDisallowedActionAllowed({ method, url, body, headers }, ctx);
        assertHttpActionAllowed({ method, url, body, headers }, ctx);
      } catch (e) {
        if (
          e instanceof ScopeViolationError ||
          e instanceof DestructiveActionError ||
          e instanceof DisallowedActionError
        ) {
          return { allow: false, reason: e.message };
        }
        throw e;
      }
      return ALLOW;
    }

    if (call.backend === "browser" && call.op === "navigate") {
      const { url } = call.args as BrowserNavigatePolicyArgs;
      try {
        assertUrlInScope(url, ctx);
      } catch (e) {
        if (e instanceof ScopeViolationError) {
          return { allow: false, reason: e.message };
        }
        throw e;
      }
      return ALLOW;
    }

    return ALLOW;
  },
};
