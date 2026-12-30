import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { inProcessSubagentSpawner } from "../harness/subagentSpawner";
import { targetFetch } from "../http/targetHeaders";
import type { SessionInfo } from "../session";
import { defaultPolicy } from "./backends/policy";
import type {
  ObservedRequest,
  ObservingBrowserBackend,
} from "./backends/types";
import { withObservedHosts } from "./browserObservedHosts";
import { buildHttpPocScript } from "./httpPoc";
import {
  isObservedUrlReachable,
  readObservedHosts,
  recordObservedRedirect,
  recordObservedRequests,
} from "./observedHosts";
import { parseObservedRequestsResult } from "./playwrightMcp";
import {
  assertCommandInScope,
  assertFindingEndpointInScope,
  assertRequestInScope,
  assertUrlInScope,
  resolverSessionFromCtx,
  ScopeViolationError,
} from "./scopeGuard";
import type { ToolContext } from "./types";

const TARGET = "https://app.example.com";
const PAGE = `${TARGET}/dashboard`;

let rootPath: string;

beforeEach(() => {
  rootPath = mkdtempSync(join(tmpdir(), "apex-observed-hosts-"));
});

afterEach(() => {
  rmSync(rootPath, { recursive: true, force: true });
});

function makeCtx({
  allowObservedHosts = true,
  root = rootPath,
}: {
  allowObservedHosts?: boolean;
  root?: string;
} = {}): ToolContext {
  return {
    subagentSpawner: inProcessSubagentSpawner,
    session: {
      id: "ses_test",
      version: "1.0.0",
      targets: [TARGET],
      config: {
        scopeConstraints: {
          strictScope: true,
          allowedHosts: ["app.example.com", "login.example.net"],
          allowObservedHosts,
        },
      },
      time: { created: Date.now(), updated: Date.now() },
      rootPath: root,
      logsPath: join(root, "logs"),
      findingsPath: join(root, "findings"),
      scratchpadPath: join(root, "scratchpad"),
      pocsPath: join(root, "pocs"),
    } as SessionInfo,
    agentCwd: root,
    target: TARGET,
  };
}

function observe(ctx: ToolContext, requests: ObservedRequest[]): void {
  recordObservedRequests(requests, ctx, resolverSessionFromCtx(ctx));
}

function httpPoc(url: string, ctx: ToolContext): string {
  return buildHttpPocScript([{ method: "GET", url, expectStatus: 200 }], ctx);
}

describe("observed hosts", () => {
  it("records only hosts an in-scope page called", () => {
    const ctx = makeCtx();
    observe(ctx, [
      { url: "https://API.example.com./v1/users", pageUrl: PAGE },
      { url: "https://api.example.org/v1/rows", pageUrl: PAGE },
      {
        url: "https://tracker.example.org/t",
        pageUrl: "https://ads.example.org/frame",
      },
      { url: "https://other.example.org/x", pageUrl: "about:blank" },
      { url: "not a url", pageUrl: PAGE },
    ]);
    expect(readObservedHosts(ctx)).toEqual([
      "api.example.com",
      "api.example.org",
    ]);
  });

  it("lets any request reach an observed host on the target's registrable domain", () => {
    const ctx = makeCtx();
    const url = "https://api.example.com/v1/users";
    expect(() => assertRequestInScope(url, ctx)).toThrow(ScopeViolationError);
    expect(() => assertCommandInScope(`curl ${url}`, ctx)).toThrow(
      ScopeViolationError,
    );

    observe(ctx, [{ url, pageUrl: PAGE }]);

    expect(() => assertRequestInScope(url, ctx)).not.toThrow();
    expect(() => assertCommandInScope(`curl ${url}`, ctx)).not.toThrow();
    expect(() => assertCommandInScope(`curl ${url}`, ctx, "poc")).not.toThrow();
    expect(() => httpPoc(url, ctx)).not.toThrow();
  });

  it("lets only a PoC reach an observed host on another registrable domain", () => {
    const ctx = makeCtx();
    const url = "https://api.example.org/v1/rows";
    expect(() => assertCommandInScope(`curl ${url}`, ctx, "poc")).toThrow(
      ScopeViolationError,
    );
    expect(() => httpPoc(url, ctx)).toThrow(ScopeViolationError);

    observe(ctx, [{ url, pageUrl: PAGE }]);

    expect(() => assertCommandInScope(`curl ${url}`, ctx, "poc")).not.toThrow();
    expect(() => httpPoc(url, ctx)).not.toThrow();
    expect(() => assertRequestInScope(url, ctx)).toThrow(ScopeViolationError);
    expect(() => assertCommandInScope(`curl ${url}`, ctx)).toThrow(
      ScopeViolationError,
    );
  });

  it("decides the same at the request guard and the strict transport", async () => {
    const ctx = makeCtx();
    const scope = resolverSessionFromCtx(ctx);
    const sameDomain = "https://api.example.com/v1/users";
    const thirdParty = "https://api.example.org/v1/rows";
    observe(ctx, [
      { url: sameDomain, pageUrl: PAGE },
      { url: thirdParty, pageUrl: PAGE },
    ]);
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async () => new Response("ok"));
    const transport = (url: string) =>
      targetFetch(scope, url, undefined, (hopUrl) =>
        isObservedUrlReachable(hopUrl, ctx, scope, "request"),
      );

    expect(() => assertRequestInScope(sameDomain, ctx)).not.toThrow();
    await expect(transport(sameDomain)).resolves.toBeDefined();

    expect(() => assertRequestInScope(thirdParty, ctx)).toThrow(
      ScopeViolationError,
    );
    await expect(transport(thirdParty)).rejects.toThrow("Scope violation");
    await expect(targetFetch(scope, sameDomain)).rejects.toThrow(
      "Scope violation",
    );
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    fetchSpy.mockRestore();
  });

  it("does not treat a non-target allowed host's domain as the target's", () => {
    const ctx = makeCtx();
    const url = "https://api.example.net/v1";
    observe(ctx, [{ url, pageUrl: PAGE }]);
    expect(() => assertRequestInScope(url, ctx)).toThrow(ScopeViolationError);
  });

  it("keeps two tenants of one hosting domain apart", () => {
    const ctx = {
      ...makeCtx(),
      target: "https://app.github.io",
    };
    ctx.session = {
      ...ctx.session,
      targets: ["https://app.github.io"],
      config: {
        scopeConstraints: {
          strictScope: true,
          allowedHosts: ["app.github.io"],
          allowObservedHosts: true,
        },
      },
    };
    const url = "https://other.github.io/api";
    observe(ctx, [{ url, pageUrl: "https://app.github.io/" }]);
    expect(readObservedHosts(ctx)).toEqual(["other.github.io"]);
    expect(() => assertRequestInScope(url, ctx)).toThrow(ScopeViolationError);
  });

  it("never makes an observed host a navigation target or a finding endpoint", () => {
    const ctx = makeCtx();
    const url = "https://api.example.com/v1/users";
    observe(ctx, [{ url, pageUrl: PAGE }]);
    expect(() => assertUrlInScope(url, ctx)).toThrow(ScopeViolationError);
    expect(() => assertFindingEndpointInScope(url, ctx)).toThrow(
      ScopeViolationError,
    );
  });

  it("still enforces the allowed ports on an observed host", () => {
    const ctx = makeCtx();
    ctx.session.config = {
      scopeConstraints: {
        ...ctx.session.config?.scopeConstraints,
        allowedPorts: [443],
      },
    };
    observe(ctx, [{ url: "https://api.example.com/v1", pageUrl: PAGE }]);
    expect(() =>
      assertRequestInScope("https://api.example.com/v1", ctx),
    ).not.toThrow();
    expect(() =>
      assertRequestInScope("https://api.example.com:8443/v1", ctx),
    ).toThrow(ScopeViolationError);
  });

  it("ignores observed hosts unless the session opted in", () => {
    const url = "https://api.example.com/v1/users";
    observe(makeCtx(), [{ url, pageUrl: PAGE }]);
    const ctx = makeCtx({ allowObservedHosts: false });
    expect(() => assertRequestInScope(url, ctx)).toThrow(ScopeViolationError);
    expect(() => assertCommandInScope(`curl ${url}`, ctx, "poc")).toThrow(
      ScopeViolationError,
    );
  });

  it("does not carry observed hosts into another session", () => {
    const url = "https://api.example.com/v1/users";
    observe(makeCtx(), [{ url, pageUrl: PAGE }]);
    const other = mkdtempSync(join(tmpdir(), "apex-observed-hosts-other-"));
    try {
      expect(() => assertRequestInScope(url, makeCtx({ root: other }))).toThrow(
        ScopeViolationError,
      );
    } finally {
      rmSync(other, { recursive: true, force: true });
    }
  });
});

describe("withObservedHosts", () => {
  function fakeBackend(queue: ObservedRequest[][]) {
    const ok = async () => ({ success: true }) as never;
    return {
      navigate: vi.fn(ok),
      snapshot: vi.fn(ok),
      screenshot: vi.fn(ok),
      click: vi.fn(ok),
      fill: vi.fn(ok),
      evaluate: vi.fn(ok),
      console: vi.fn(ok),
      getCookies: vi.fn(ok),
      drainObservedRequests: vi.fn(async () => queue.shift() ?? []),
    } satisfies ObservingBrowserBackend;
  }

  it("records what a page requested during a browser action", async () => {
    const ctx = makeCtx();
    const backend = fakeBackend([
      [],
      [{ url: "https://api.example.com/v1", pageUrl: PAGE }],
    ]);
    await withObservedHosts(backend, ctx).navigate(PAGE);
    expect(backend.navigate).toHaveBeenCalledWith(PAGE);
    expect(readObservedHosts(ctx)).toEqual(["api.example.com"]);
  });

  it("drops what the agent's own evaluate script requested", async () => {
    const ctx = makeCtx();
    const backend = fakeBackend([
      [],
      [{ url: "https://evil.example.org/x", pageUrl: PAGE }],
      [{ url: "https://api.example.com/v1", pageUrl: PAGE }],
    ]);
    const browser = withObservedHosts(backend, ctx);
    await browser.evaluate({ script: "fetch('https://evil.example.org/x')" });
    expect(readObservedHosts(ctx)).toEqual([]);
    await browser.click({ element: "Save" });
    expect(readObservedHosts(ctx)).toEqual(["api.example.com"]);
  });

  it("records after a failed action and survives a failed drain", async () => {
    const ctx = makeCtx();
    const backend = fakeBackend([]);
    backend.drainObservedRequests
      .mockRejectedValueOnce(new Error("no page"))
      .mockResolvedValueOnce([
        { url: "https://api.example.com/v1", pageUrl: PAGE },
      ]);
    backend.navigate.mockRejectedValueOnce(new Error("timeout"));
    await expect(
      withObservedHosts(backend, ctx).navigate(PAGE),
    ).rejects.toThrow("timeout");
    expect(readObservedHosts(ctx)).toEqual(["api.example.com"]);
  });

  it("leaves the backend alone when the session did not opt in", () => {
    const backend = fakeBackend([]);
    expect(
      withObservedHosts(backend, makeCtx({ allowObservedHosts: false })),
    ).toBe(backend);
  });
});

describe("parseObservedRequestsResult", () => {
  it("reads the requests out of a run-code result", () => {
    const requests = [{ url: "https://api.example.com/v1", pageUrl: PAGE }];
    expect(
      parseObservedRequestsResult(
        `### Result\n${JSON.stringify(requests)}\n\n### Ran Playwright code\nawait (async (page) => {})(page);`,
      ),
    ).toEqual(requests);
    expect(parseObservedRequestsResult(requests)).toEqual(requests);
  });

  it("returns nothing for a result it cannot read", () => {
    expect(parseObservedRequestsResult("### Result\nundefined")).toEqual([]);
    expect(parseObservedRequestsResult([{ url: 1 }, null])).toEqual([]);
    expect(parseObservedRequestsResult(undefined)).toEqual([]);
  });
});

describe("browser navigation and redirect observed hosts", () => {
  it("records same-registrable-domain redirects from in-scope pages, ignoring third-party or out-of-scope redirects", () => {
    const ctx = makeCtx();
    observe(ctx, [
      {
        url: "https://auth.example.com/login",
        pageUrl: TARGET,
        isRedirect: true,
      },
      {
        url: "https://idp.thirdparty.org/authorize",
        pageUrl: TARGET,
        isRedirect: true,
      },
      {
        url: "https://other.example.com/callback",
        pageUrl: "https://untrusted.example.org/",
        isRedirect: true,
      },
    ]);
    expect(readObservedHosts(ctx)).toEqual(["auth.example.com"]);
  });

  it("allows browser.navigate to observed same-registrable-domain hosts when opted in, but denies third-party or opt-out", async () => {
    const ctx = makeCtx({ allowObservedHosts: true });
    observe(ctx, [
      { url: "https://auth.example.com/login", pageUrl: PAGE },
      { url: "https://cdn.thirdparty.org/app.js", pageUrl: PAGE },
    ]);

    expect(
      await defaultPolicy.beforeCall({
        backend: "browser",
        op: "navigate",
        args: { url: "https://auth.example.com/login" },
        ctx,
      }),
    ).toEqual({ allow: true });

    const thirdParty = await defaultPolicy.beforeCall({
      backend: "browser",
      op: "navigate",
      args: { url: "https://cdn.thirdparty.org/app.js" },
      ctx,
    });
    expect(thirdParty.allow).toBe(false);

    const optOut = await defaultPolicy.beforeCall({
      backend: "browser",
      op: "navigate",
      args: { url: "https://auth.example.com/login" },
      ctx: makeCtx({ allowObservedHosts: false, root: rootPath }),
    });
    expect(optOut.allow).toBe(false);
  });

  it("recordObservedRedirect records same-registrable-domain redirects only when opted in", () => {
    const optedOut = makeCtx({ allowObservedHosts: false });
    recordObservedRedirect(
      TARGET,
      "https://auth.example.com/login",
      optedOut,
      resolverSessionFromCtx(optedOut),
    );
    expect(readObservedHosts(optedOut)).toEqual([]);

    const optedIn = makeCtx({ allowObservedHosts: true });
    const scope = resolverSessionFromCtx(optedIn);
    recordObservedRedirect(
      TARGET,
      "https://auth.example.com/login",
      optedIn,
      scope,
    );
    recordObservedRedirect(
      TARGET,
      "https://idp.thirdparty.org/authorize",
      optedIn,
      scope,
    );
    expect(readObservedHosts(optedIn)).toEqual(["auth.example.com"]);
  });
});
