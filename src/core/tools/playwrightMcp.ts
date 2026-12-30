/**
 * Playwright MCP Browser Tools
 *
 * Provides browser automation via Playwright MCP server.
 *
 * Two modes:
 * - "pentest": Automated pentesting agent - XSS validation, form-based attacks, evidence collection
 * - "operator": User-driven operator mode - SPA reconnaissance, authenticated flows, attack surface mapping
 */

import { randomUUID } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { unlink, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import type { Client } from "@modelcontextprotocol/sdk/client/index.js";
import {
  type McpConnection,
  type McpTransportConfig,
  openMcpConnection,
} from "../mcpConnectors";
import type {
  ObservedRequest,
  ObservingBrowserBackend,
} from "./backends/types";
import {
  type BrowserHeaderPolicy,
  browserHeaderRouteFunction,
} from "./browserHeaderRouting";
import {
  type BrowserToolMode,
  createBackendBrowserToolFactories,
} from "./browserToolFactories";

export type { BrowserToolMode } from "./browserToolFactories";

import type { Logger } from "../logger";
import {
  type CamoufoxLaunchOptions,
  COMPUTER_USE_VIEWPORT_SIZE,
  ENDPOINT_DISPLAY_BASE,
  ENDPOINT_VIEWPORT_SIZE,
  ensureCamoufox,
  parseDisplayNumber,
  parseViewportSize,
  resolveCamoufoxLaunchOptions,
} from "./camoufox";

/**
 * Playwright `BrowserContext.storageState()` shape — the JSON-serialisable
 * snapshot of cookies + per-origin storage that Playwright uses to round-trip
 * authentication state between contexts.
 */
export interface BrowserStorageState {
  cookies: Array<{
    name: string;
    value: string;
    domain: string;
    path: string;
    expires?: number;
    httpOnly?: boolean;
    secure?: boolean;
    sameSite?: "Strict" | "Lax" | "None";
  }>;
  origins: Array<{
    origin: string;
    localStorage: Array<{ name: string; value: string }>;
  }>;
}

// Types for tool results
export interface BrowserNavigateResult {
  success: boolean;
  url: string;
  title?: string;
  result?: unknown;
  error?: string;
}

export interface BrowserScreenshotResult {
  success: boolean;
  path?: string;
  message?: string;
  error?: string;
}

export interface BrowserClickResult {
  success: boolean;
  element?: string;
  result?: unknown;
  error?: string;
}

export interface BrowserFillResult {
  success: boolean;
  element?: string;
  result?: unknown;
  error?: string;
}

export interface BrowserEvaluateResult {
  success: boolean;
  script?: string;
  result?: unknown;
  error?: string;
}

export interface BrowserConsoleResult {
  success: boolean;
  messages?: Array<{ type: string; text: string }>;
  result?: unknown;
  error?: string;
}

const MCP_CONNECT_TIMEOUT_MS = 30_000;
const MCP_TOOL_CALL_TIMEOUT_MS = 60_000;
const MCP_CLOSE_TIMEOUT_MS = 5_000;

/**
 * Transform a user-provided script into a function expression for Playwright's browser_evaluate.
 *
 * Handles three cases:
 * 1. Plain expressions: `document.cookie` → `() => (document.cookie)`
 * 2. Function expressions: `() => document.cookie` → unchanged
 * 3. IIFEs: `(() => { ... })()` → `() => { ... }`
 *
 * IIFEs are problematic because they evaluate to a value, not a function,
 * causing "result is not a function" errors when Playwright tries to call them.
 *
 * @internal Exported for testing
 */
export function transformScriptToFunction(script: string): string {
  const trimmed = script.trim();

  // Detect IIFE pattern: (function...)() or (() => ...)() or (async () => ...)()
  // Must start with ( followed by (async )?(function or () and end with ()
  const iifeTrailing = /\(\s*\)\s*;?\s*$/.test(trimmed);
  const iifeLeading = /^\s*\((?:async\s+)?(?:function|\()/.test(trimmed);

  if (iifeLeading && iifeTrailing) {
    // This is an IIFE - extract the function without the trailing invocation ()
    let extracted = trimmed.replace(/\(\s*\)\s*;?\s*$/, "").trim();
    // Remove the outer wrapping parentheses: (fn) -> fn
    if (extracted.startsWith("(") && extracted.endsWith(")")) {
      extracted = extracted.slice(1, -1).trim();
    }
    return extracted;
  }

  // Regular function expression or plain expression
  const isFunction =
    /^\s*(async\s+)?\(/.test(script) ||
    /^\s*(async\s+)?function\s*\(/.test(script);
  return isFunction ? script : `() => (${script})`;
}

// Starts recording on the first call, then hands over what was recorded since.
// Fetch/XHR redirect hops are skipped so third-party open redirects cannot
// widen PoC scope; top-level document redirects are flagged so the host layer
// can retain same-registrable-domain sign-in redirects.
const OBSERVED_REQUESTS_FUNCTION = `async (page) => {
  const context = page.context();
  if (!context.__apexObservedRequests) {
    const seen = (context.__apexObservedRequests = []);
    context.on('request', (request) => {
      try {
        if (seen.length >= 500) return;
        const type = request.resourceType();
        const prev = request.redirectedFrom();
        if ((type === 'fetch' || type === 'xhr') && !prev) {
          seen.push({ url: request.url(), pageUrl: request.frame().url() });
        } else if (type === 'document' && prev) {
          seen.push({ url: request.url(), pageUrl: prev.url(), isRedirect: true });
        }
      } catch {}
    });
  }
  return context.__apexObservedRequests.splice(0);
}`;

/** @internal Exported for testing. */
export function parseObservedRequestsResult(
  result: unknown,
): ObservedRequest[] {
  let parsed: unknown = result;
  if (typeof result === "string") {
    const stripped = result
      .replace(/^###\s*Result\s*\n?/, "")
      .replace(/\n\n###[\s\S]*$/, "")
      .trim();
    try {
      parsed = JSON.parse(stripped);
    } catch {
      return [];
    }
  }
  if (!Array.isArray(parsed)) return [];
  return parsed.filter(
    (entry): entry is ObservedRequest =>
      typeof entry?.url === "string" && typeof entry?.pageUrl === "string",
  );
}

/**
 * Parse the response payload from `browser_run_code` returning a
 * `BrowserContext.storageState()` JSON object. Playwright MCP wraps results
 * as `### Result\n<value>\n\n### Ran Playwright code\n...` strings, so we
 * strip the prefix/suffix and JSON-parse the middle. Falls back to a JSON
 * object regex extract for older MCP variants. Returns `null` for any
 * shape we can't decode rather than throwing.
 *
 * @internal Exported for testing.
 */
export function parseStorageStateResult(
  result: unknown,
): BrowserStorageState | null {
  if (!result) return null;

  if (typeof result === "string") {
    const stripped = result
      .replace(/^###\s*Result\s*\n?/, "")
      .replace(/\n\n###[\s\S]*$/, "")
      .trim();
    try {
      const parsed = JSON.parse(stripped);
      if (parsed && typeof parsed === "object" && "cookies" in parsed) {
        return parsed as BrowserStorageState;
      }
      if (typeof parsed === "string") {
        const inner = JSON.parse(parsed);
        if (inner && typeof inner === "object" && "cookies" in inner) {
          return inner as BrowserStorageState;
        }
      }
    } catch {
      const jsonMatch = stripped.match(/\{[\s\S]*\}/);
      if (jsonMatch) {
        try {
          const inner = JSON.parse(jsonMatch[0]);
          if (inner && typeof inner === "object" && "cookies" in inner) {
            return inner as BrowserStorageState;
          }
        } catch {
          /* fall through */
        }
      }
    }
    return null;
  }

  if (typeof result === "object" && "cookies" in (result as object)) {
    return result as BrowserStorageState;
  }

  return null;
}

/**
 * Race a promise against a timeout. Rejects with a descriptive error
 * if the timeout fires first.
 */
function withTimeout<T>(
  promise: Promise<T>,
  ms: number,
  message: string,
): Promise<T> {
  let timer: ReturnType<typeof setTimeout>;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(message)), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

/**
 * Per-launch UUID inherited by the node child, Camoufox, and its content
 * processes. Lets teardown find the tree by identity rather than ancestry,
 * which breaks the moment the node dies and its browser reparents to init.
 */
const BROWSER_LAUNCH_ENV = "PENSAR_BROWSER_LAUNCH_ID";

/** Live pids stamped with `key=value`; `/proc/<pid>/environ` is fixed at exec. */
export function collectPidsByEnvMarker(key: string, value: string): number[] {
  let entries: string[];
  try {
    entries = readdirSync("/proc");
  } catch {
    return [];
  }

  const needle = `${key}=${value}`;
  const pids: number[] = [];
  for (const name of entries) {
    if (!/^\d+$/.test(name)) continue;
    const pid = Number(name);
    if (pid === process.pid) continue;
    try {
      if (
        readFileSync(`/proc/${pid}/environ`, "utf8")
          .split("\0")
          .includes(needle)
      ) {
        pids.push(pid);
      }
    } catch {
      // exited, or not ours to inspect
    }
  }
  return pids;
}

// ---------------------------------------------------------------------------
// Module-level defaults (used when not explicitly provided)
// ---------------------------------------------------------------------------

let defaultHeadless = true;

/**
 * Default User-Agent string for new browser sessions.
 *
 * Playwright MCP's Chromium default advertises `HeadlessChrome/…`, which is
 * the single most common trigger for nginx / Cloudflare / generic-WAF 403s
 * on targets we're otherwise authorised to test. Override the default to a
 * real desktop Chrome UA so the browser isn't immediately fingerprinted as
 * a headless bot at the edge.
 */
let defaultUserAgent: string | undefined =
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

/**
 * Hard floor for viewport size — used when both the explicit constructor
 * arg and the module-level default are `undefined`, and the session is not
 * on an endpoint-tier display. Guarantees that `new PlaywrightMcpSession()`
 * always launches at a real desktop resolution and never silently falls
 * back to Chromium's tiny built-in just because someone called
 * `setViewportSize(undefined)`. Must match computer-use Xvfb (Console shim).
 *
 * The only way to opt out is to pass `null` explicitly to the constructor.
 */
const HARDCODED_VIEWPORT_FALLBACK = COMPUTER_USE_VIEWPORT_SIZE;

/**
 * Default viewport size (format: `WIDTH,HEIGHT`) for new browser sessions.
 * 1920x1080 matches computer-use desktops; endpoint displays (`:10+`) override
 * to 1280x720 in the constructor so Camoufox fills the streamed Xvfb.
 */
let defaultViewportSize: string | undefined = HARDCODED_VIEWPORT_FALLBACK;

/**
 * Configure the default headless mode for new browser sessions.
 * Call this BEFORE any browser tools are created.
 * Default is headless=true for normal operation.
 */
export function setHeadlessMode(headless: boolean): void {
  defaultHeadless = headless;
}

/**
 * Configure the default User-Agent for new browser sessions.
 * Pass `undefined` to fall back to Chromium's built-in UA.
 */
export function setUserAgent(userAgent: string | undefined): void {
  defaultUserAgent = userAgent;
}

/**
 * Configure the default viewport size for new browser sessions.
 * Format is `"WIDTH,HEIGHT"`, e.g. `"1920,1080"`.
 * Pass `undefined` to fall back to Chromium's default viewport.
 */
export function setViewportSize(viewportSize: string | undefined): void {
  defaultViewportSize = viewportSize;
}

export type BrowserEngine = "camoufox" | "chrome";

/** One start of the Playwright MCP server and the browser it drives. */
interface Launch {
  launchId: string;
  configPath?: string;
  connection?: McpConnection;
}

export interface PlaywrightMcpSessionOptions {
  readonly headless?: boolean;
  readonly userAgent?: string | null;
  readonly viewportSize?: string | null;
  readonly headerPolicy?: BrowserHeaderPolicy;
  /**
   * Browser to launch. Camoufox (Firefox) is the default for pentest traffic.
   * Chrome is required for Sign in with Google — Google blocks Camoufox.
   */
  readonly engine?: BrowserEngine;
  /**
   * X display for this session's spawned browser (e.g. `":11"`). Overrides
   * `process.env.DISPLAY` for THIS session only. Required for per-agent display
   * isolation: when several headed sessions run in one process (e.g. concurrent
   * per-endpoint pentests), a single process-wide `DISPLAY` env can't separate
   * them, so each is given its own display explicitly.
   */
  readonly display?: string;
}

/**
 * Isolated MCP browser session.
 *
 * Each instance owns its own Playwright MCP child-process and browser.
 * Create one per agent so concurrent agents never collide on the same
 * browser context.
 *
 * Runs on the shared MCP connection, which bounds connect and close and
 * kills the server's process tree; adds the launch-marker sweep for a
 * browser orphaned by a dead server, and per-call abort + timeout.
 */
export class PlaywrightMcpSession {
  /** The connected browser; null until the first call and after it goes away. */
  private launch: Launch | null = null;
  /** The launch still connecting, if any. */
  private starting: Launch | null = null;
  private connecting: Promise<Client> | null = null;
  private readonly headless: boolean;
  private readonly userAgent: string | undefined;
  private readonly viewportSize: string | undefined;
  private readonly headerPolicy: BrowserHeaderPolicy | undefined;
  /** X display for the spawned browser; overrides `process.env.DISPLAY`. */
  private readonly display: string | undefined;
  readonly engine: BrowserEngine;
  /** Cached Camoufox launch options — resolved once, reused on reconnect. */
  private cachedCamouOptions: CamoufoxLaunchOptions | null = null;

  /**
   * Each option is three-state: `undefined` → module default, value → use it,
   * `null` → opt out of the default and let Chromium pick. Viewport has a
   * hard floor of `HARDCODED_VIEWPORT_FALLBACK` to avoid Chromium's tiny built-in.
   */
  constructor(options: PlaywrightMcpSessionOptions = {}) {
    const { headless, userAgent, viewportSize, headerPolicy, display, engine } =
      options;
    this.engine = engine ?? "camoufox";

    // An explicit `display` option wins over the process-wide env (needed when
    // concurrent headed sessions each need their own display); fall back to
    // `process.env.DISPLAY`.
    this.display = display ?? process.env.DISPLAY ?? undefined;

    // An explicit option always wins. Otherwise, if a virtual display is
    // present (an explicit one, or a Daytona computer-use desktop on
    // `process.env.DISPLAY`), default to headed — Camoufox is far less
    // detectable headful and the display lets the session be streamed/observed.
    // With no display we keep the module default (headless). Mirrors the
    // `DISPLAY`-aware policy already used on the sandbox-executor path
    // (`sandboxPlaywright.ts`).
    this.headless = headless ?? (this.display ? false : defaultHeadless);
    this.userAgent =
      userAgent === null ? undefined : (userAgent ?? defaultUserAgent);
    // Viewport resolution:
    //   1. explicit `viewportSize` / `null` opt-out
    //   2. endpoint-tier display (`:10+`) → 1280x720 (matches Console Xvfb)
    //   3. module default / 1920x1080 floor (matches computer-use `:0`–`:9`)
    // `ENDPOINT_DISPLAY_BASE` must stay aligned with Console desktopSession.ts
    // and the agent-image Xvfb shim.
    if (viewportSize === null) {
      this.viewportSize = undefined;
    } else if (viewportSize !== undefined) {
      this.viewportSize = viewportSize;
    } else {
      const displayNum = parseDisplayNumber(this.display);
      this.viewportSize =
        displayNum !== undefined && displayNum >= ENDPOINT_DISPLAY_BASE
          ? ENDPOINT_VIEWPORT_SIZE
          : (defaultViewportSize ?? HARDCODED_VIEWPORT_FALLBACK);
    }

    this.headerPolicy =
      headerPolicy &&
      headerPolicy.allowedHosts.length > 0 &&
      Object.keys(headerPolicy.headers).length > 0
        ? {
            allowedHosts: [...headerPolicy.allowedHosts],
            allowedPorts: [...headerPolicy.allowedPorts],
            headers: { ...headerPolicy.headers },
          }
        : undefined;
  }

  /**
   * Closes the launch's MCP server through the shared connection, which kills
   * its process tree, then reaps anything still carrying the launch's marker:
   * a browser orphaned when the server died is no longer its descendant.
   * Only ever touches this launch's processes, so a stale launch can't kill a
   * newer one.
   */
  private async shutDown(launch: Launch): Promise<void> {
    await launch.connection?.close();
    for (const pid of collectPidsByEnvMarker(
      BROWSER_LAUNCH_ENV,
      launch.launchId,
    )) {
      try {
        process.kill(pid, "SIGKILL");
      } catch {
        // Already gone — fine
      }
    }
    if (launch.configPath) await unlink(launch.configPath).catch(() => {});
  }

  /** The server went away on its own: drop it so the next call relaunches. */
  private onServerClosed(launch: Launch): void {
    if (this.launch !== launch) return;
    this.launch = null;
    void this.shutDown(launch);
  }

  /** Abandons a launch still connecting, e.g. after it timed out. */
  private abandonStart(): void {
    const starting = this.starting;
    this.starting = null;
    this.connecting = null;
    if (starting) void this.shutDown(starting);
  }

  private async buildMcpLaunch(launchId: string): Promise<{
    cfg: unknown;
    env: Record<string, string>;
  }> {
    const env: Record<string, string> = { [BROWSER_LAUNCH_ENV]: launchId };
    if (this.display) env.DISPLAY = this.display;

    if (this.engine === "chrome") {
      const parsed = this.viewportSize
        ? parseViewportSize(this.viewportSize)
        : undefined;
      const viewport = parsed
        ? { width: parsed[0], height: parsed[1] }
        : undefined;
      return {
        cfg: {
          browser: {
            browserName: "chromium",
            launchOptions: {
              channel: "chrome",
              headless: this.headless,
              // Sandbox images run as root, where Chrome refuses to start sandboxed.
              chromiumSandbox: false,
              args: ["--disable-dev-shm-usage"],
            },
            contextOptions: {
              ...(viewport ? { viewport } : {}),
            },
          },
        },
        env,
      };
    }

    // Drive an anti-detect Camoufox (Firefox) instead of vanilla Chromium.
    // camoufox-js produces the executablePath / args / firefoxUserPrefs / env
    // that carry the fingerprint; MCP drives that browser through the same
    // tool API. We pass these via a temp config file rather than CLI flags.
    // Resolve once per session lifetime so reconnects keep the same fingerprint.
    await ensureCamoufox();
    if (!this.cachedCamouOptions) {
      // Apply viewportSize as Camoufox `window` so the headed browser fills
      // the bound Xvfb desktop (previously stored but never forwarded —
      // Camoufox randomised the window and overflowed 720p endpoint streams).
      const window = this.viewportSize
        ? parseViewportSize(this.viewportSize)
        : undefined;
      this.cachedCamouOptions = await resolveCamoufoxLaunchOptions(
        this.headless,
        window ? { window } : undefined,
      );
    }
    const camou = this.cachedCamouOptions;
    return {
      cfg: {
        browser: {
          browserName: "firefox",
          launchOptions: {
            executablePath: camou.executablePath,
            args: camou.args,
            firefoxUserPrefs: camou.firefoxUserPrefs,
            headless: camou.headless,
          },
        },
      },
      env: {
        ...Object.fromEntries(
          Object.entries(camou.env).map(([k, v]) => [k, String(v)]),
        ),
        ...env,
      },
    };
  }

  private async installHeaderRoute(client: Client): Promise<void> {
    if (!this.headerPolicy) return;
    await withTimeout(
      client.callTool({
        name: "browser_run_code",
        arguments: {
          code: browserHeaderRouteFunction(this.headerPolicy),
        },
      }),
      MCP_TOOL_CALL_TIMEOUT_MS,
      "Browser header route installation timed out",
    );
  }

  /**
   * Initialize or return existing MCP client connection for this session.
   * Concurrent callers share one launch; a server that went away is
   * relaunched.
   */
  async initialize(): Promise<Client> {
    const current = this.launch;
    if (current?.connection?.alive) return current.connection.client;
    if (current) {
      this.launch = null;
      void this.shutDown(current);
    }
    if (!this.connecting) {
      const connecting = this.start().finally(() => {
        if (this.connecting === connecting) this.connecting = null;
      });
      this.connecting = connecting;
    }
    return this.connecting;
  }

  private async start(): Promise<Client> {
    const launch: Launch = { launchId: randomUUID() };
    this.starting = launch;
    const abandoned = () => this.starting !== launch;
    try {
      const server = await this.prepareLaunch(launch);
      if (abandoned()) throw new Error("Browser session disconnected");
      const connection = openMcpConnection(server, {
        name: "playwright",
        closeTimeoutMs: MCP_CLOSE_TIMEOUT_MS,
        onClose: () => this.onServerClosed(launch),
      });
      launch.connection = connection;
      await connection.connect(MCP_CONNECT_TIMEOUT_MS);
      await this.installHeaderRoute(connection.client);
      if (abandoned()) throw new Error("Browser session disconnected");
      this.starting = null;
      this.launch = launch;
      return connection.client;
    } catch (error) {
      if (!abandoned()) this.starting = null;
      await this.shutDown(launch);
      throw error;
    }
  }

  /** Writes the launch's Playwright MCP config and returns how to start the server. */
  private async prepareLaunch(launch: Launch): Promise<McpTransportConfig> {
    const require_ = createRequire(import.meta.url);
    const mcpPkgJsonPath = require_.resolve("@playwright/mcp/package.json");
    const cliPath = join(dirname(mcpPkgJsonPath), "cli.js");

    const { cfg, env } = await this.buildMcpLaunch(launch.launchId);
    launch.configPath = join(
      tmpdir(),
      `pensar-mcp-${process.pid}-${Date.now()}.json`,
    );
    await writeFile(launch.configPath, JSON.stringify(cfg), {
      encoding: "utf-8",
      mode: 0o600,
    });
    return {
      transport: "stdio",
      command: "node",
      args: [cliPath, "--isolated", "--config", launch.configPath],
      env,
    };
  }

  /**
   * Disconnect and cleanup this session's MCP client and browser.
   *
   * Never hangs: the shared connection gives the server a bounded graceful
   * close, then kills its process tree. Does NOT call browser_close (which
   * could block for 60 s if the server is hung).
   */
  async disconnect(): Promise<void> {
    const launches = [this.launch, this.starting].filter(
      (launch): launch is Launch => launch !== null,
    );
    this.launch = null;
    this.starting = null;
    this.connecting = null;
    await Promise.all(launches.map((launch) => this.shutDown(launch)));
  }

  /** Check if this session's client is currently connected. */
  isConnected(): boolean {
    return this.launch !== null;
  }

  /**
   * Snapshot this session's full Playwright storage state (cookies + per-origin
   * localStorage) by invoking `BrowserContext.storageState()` through the
   * MCP `browser_run_code` tool.
   *
   * Returns `null` when the session has never been initialised (no Chromium
   * to ask), when no page is open, or when the call / response parse fails.
   * Callers should treat a `null` result as "no auth state to clone" and
   * proceed with an unseeded session.
   *
   * Cheap to call repeatedly — the underlying MCP call is a few KB of JSON.
   */
  async captureStorageState(): Promise<BrowserStorageState | null> {
    if (!this.isConnected()) return null;

    try {
      const result = await this.callTool("browser_run_code", {
        code: `async (page) => { return await page.context().storageState(); }`,
      });

      return parseStorageStateResult(result);
    } catch {
      return null;
    }
  }

  /**
   * Seed this session's browser context with a previously-captured
   * {@link BrowserStorageState}. Initialises the session if it hasn't been
   * connected yet, then injects:
   *
   * - cookies, immediately, via `BrowserContext.addCookies()`
   * - per-origin localStorage, lazily, via `BrowserContext.addInitScript()`
   *   so the values are written into `localStorage` whenever a page from
   *   that origin loads
   *
   * The init-script approach means localStorage is restored on the next
   * `browser_navigate` call — calling `browser_evaluate` on `about:blank`
   * before navigating won't see the seeded values (those live on the
   * target origin). Cookies are visible immediately and will be sent on
   * the first navigation.
   *
   * Best-effort: errors are swallowed so a seeding failure never blocks
   * the worker from running with an unauthenticated session.
   */
  async seedStorageState(state: BrowserStorageState): Promise<void> {
    await this.initialize();

    const code = `async (page) => {
      const ctx = page.context();
      const state = ${JSON.stringify(state)};
      if (state.cookies && state.cookies.length > 0) {
        try { await ctx.addCookies(state.cookies); } catch (e) {}
      }
      if (state.origins && state.origins.length > 0) {
        const parts = [];
        for (const o of state.origins) {
          if (!o.localStorage || o.localStorage.length === 0) continue;
          const setters = o.localStorage.map(function(it) {
            return 'try{localStorage.setItem(' + JSON.stringify(it.name) + ',' + JSON.stringify(it.value) + ');}catch(e){}';
          }).join('');
          parts.push('if (location.origin === ' + JSON.stringify(o.origin) + ') {' + setters + '}');
        }
        if (parts.length > 0) {
          try { await ctx.addInitScript({ content: parts.join('\\n') }); } catch (e) {}
        }
      }
      return { ok: true, cookies: (state.cookies||[]).length, origins: (state.origins||[]).length };
    }`;

    try {
      await this.callTool("browser_run_code", { code });
    } catch {
      // Best-effort — proceed even if seeding partially or fully failed.
    }
  }

  /**
   * Call a tool on this session's MCP server and extract the result.
   *
   * Each call is guarded by:
   * 1. The SDK's native abort signal (properly cancels the request)
   * 2. An outer timeout (in case the SDK's cancellation gets stuck)
   * 3. A relaunch on the next call once the server has gone away
   */
  async callTool(
    toolName: string,
    args: Record<string, unknown>,
    abortSignal?: AbortSignal,
  ): Promise<unknown> {
    if (abortSignal?.aborted) {
      throw new Error("Browser tool call aborted");
    }

    let client: Client;
    try {
      client = await withTimeout(
        this.initialize(),
        MCP_CONNECT_TIMEOUT_MS,
        "MCP client initialization timed out",
      );
    } catch (error) {
      this.abandonStart();
      throw error;
    }

    const callController = new AbortController();
    let abortCleanup: (() => void) | undefined;

    if (abortSignal) {
      const handler = () => callController.abort(abortSignal.reason);
      if (abortSignal.aborted) {
        callController.abort(abortSignal.reason);
      } else {
        abortSignal.addEventListener("abort", handler, { once: true });
        abortCleanup = () => abortSignal.removeEventListener("abort", handler);
      }
    }

    const timeoutTimer = setTimeout(
      () =>
        callController.abort(
          new Error(
            `Browser tool "${toolName}" timed out after ${MCP_TOOL_CALL_TIMEOUT_MS / 1000}s`,
          ),
        ),
      MCP_TOOL_CALL_TIMEOUT_MS,
    );

    try {
      const result = await client.callTool(
        { name: toolName, arguments: args },
        undefined,
        { signal: callController.signal },
      );

      if (result && "content" in result && Array.isArray(result.content)) {
        const imageContent = result.content.find(
          (c: { type: string }) => c.type === "image",
        );
        if (imageContent && "data" in imageContent) {
          return { type: "image", data: imageContent.data };
        }

        const textContent = result.content.find(
          (c: { type: string }) => c.type === "text",
        );
        if (textContent && "text" in textContent) {
          try {
            return JSON.parse(textContent.text as string);
          } catch {
            return textContent.text;
          }
        }
        return result.content;
      }

      return result;
    } finally {
      clearTimeout(timeoutTimer);
      abortCleanup?.();
    }
  }
}

export function createPlaywrightBrowserBackend(
  evidenceDir: string,
  logger?: Logger,
  abortSignal?: AbortSignal,
  headless?: boolean,
  userAgent?: string | null,
  viewportSize?: string | null,
  existingSession?: PlaywrightMcpSession,
  headerPolicy?: BrowserHeaderPolicy,
): ObservingBrowserBackend {
  let session: PlaywrightMcpSession;

  if (existingSession) {
    session = existingSession;
    // Owner manages disconnect — do NOT register an abort handler here,
    // otherwise an inheriting sub-agent finishing first would tear down
    // the parent's browser mid-flight.
  } else {
    // PlaywrightMcpSession's constructor folds in the module-level
    // defaults (1920x1080 viewport, desktop Chrome UA, headless=true)
    // when these options are undefined — pass them through verbatim.
    session = new PlaywrightMcpSession({
      headless,
      userAgent,
      viewportSize,
      headerPolicy,
    });

    if (abortSignal) {
      const onAbort = () => session.disconnect().catch(() => {});
      abortSignal.addEventListener("abort", onAbort, { once: true });
    }
  }

  // Ensure evidence directory exists
  if (!existsSync(evidenceDir)) {
    mkdirSync(evidenceDir, { recursive: true });
  }

  return {
    navigate: async (url) => {
      try {
        const result = await session.callTool(
          "browser_navigate",
          { url },
          abortSignal,
        );
        return {
          success: true,
          url,
          result,
        };
      } catch (error: unknown) {
        const message = error instanceof Error ? error.message : String(error);
        logger?.error(`browser_navigate failed: ${message}`);
        return { success: false, url, error: message };
      }
    },
    screenshot: async ({ filename }) => {
      try {
        const result = await session.callTool(
          "browser_take_screenshot",
          {},
          abortSignal,
        );

        // Extract base64 image data from various response formats
        let base64Data: string | undefined;

        if (result && typeof result === "object") {
          const r = result as Record<string, unknown>;

          // Format 1: { type: "image", data: "<base64>" } — from callTool's image extraction
          if ("data" in r && typeof r.data === "string") {
            base64Data = r.data;
          }

          // Format 2: Raw MCP content array — [{type:"image", data:"...", mimeType:"..."}]
          if (!base64Data && Array.isArray(result)) {
            const imgItem = (result as Array<Record<string, unknown>>).find(
              (c) => c.type === "image" && typeof c.data === "string",
            );
            if (imgItem) {
              base64Data = imgItem.data as string;
            }
          }
        }

        if (base64Data) {
          const timestamp = new Date().toISOString().replace(/[:.]/g, "-");
          const screenshotFilename = `${filename}_${timestamp}.png`;
          const screenshotPath = join(evidenceDir, screenshotFilename);
          const dir = dirname(screenshotPath);
          if (!existsSync(dir)) {
            mkdirSync(dir, { recursive: true });
          }
          writeFileSync(screenshotPath, Buffer.from(base64Data, "base64"));
          return {
            success: true,
            path: screenshotPath,
            message: `Screenshot saved to ${screenshotPath}`,
          };
        }

        // Log the actual response shape to aid debugging
        const resultShape =
          result === null
            ? "null"
            : Array.isArray(result)
              ? `array(${(result as unknown[]).length})`
              : typeof result === "object"
                ? `object(${Object.keys(result as Record<string, unknown>).join(",")})`
                : typeof result;
        return {
          success: false,
          error: `No screenshot data returned (response type: ${resultShape})`,
        };
      } catch (error: unknown) {
        const message = error instanceof Error ? error.message : String(error);
        logger?.error(`browser_screenshot failed: ${message}`);
        return { success: false, error: message };
      }
    },
    snapshot: async () => {
      try {
        const result = await session.callTool(
          "browser_snapshot",
          {},
          abortSignal,
        );
        return {
          success: true,
          snapshot:
            typeof result === "string"
              ? result
              : JSON.stringify(result, null, 2),
        };
      } catch (error: unknown) {
        const message = error instanceof Error ? error.message : String(error);
        logger?.error(`browser_snapshot failed: ${message}`);
        return { success: false, error: message };
      }
    },
    click: async ({ element, ref }) => {
      try {
        const args: Record<string, unknown> = { element };
        if (ref) {
          args.ref = ref;
        }
        const result = await session.callTool(
          "browser_click",
          args,
          abortSignal,
        );
        return { success: true, element, result };
      } catch (error: unknown) {
        const message = error instanceof Error ? error.message : String(error);
        logger?.error(`browser_click failed: ${message}`);
        return { success: false, error: message };
      }
    },
    fill: async ({ element, ref, value }) => {
      try {
        // Note: Playwright MCP uses "browser_type" for filling fields
        const args: Record<string, unknown> = { element, text: value };
        if (ref) {
          args.ref = ref;
        }
        const result = await session.callTool(
          "browser_type",
          args,
          abortSignal,
        );
        return { success: true, element, result };
      } catch (error: unknown) {
        const message = error instanceof Error ? error.message : String(error);
        logger?.error(`browser_fill failed: ${message}`);
        return { success: false, error: message };
      }
    },
    evaluate: async ({ script }) => {
      try {
        const fnScript = transformScriptToFunction(script);

        const result = await session.callTool(
          "browser_evaluate",
          { function: fnScript },
          abortSignal,
        );
        // Result first: the script echo can be long.
        return { success: true, result, script };
      } catch (error: unknown) {
        const message = error instanceof Error ? error.message : String(error);
        logger?.error(`browser_evaluate failed: ${message}`);
        return { success: false, error: message };
      }
    },
    console: async () => {
      try {
        const result = await session.callTool(
          "browser_console_messages",
          {},
          abortSignal,
        );

        // Parse console messages if they're in JSON format
        let messages: Array<{ type: string; text: string }> | undefined;
        if (typeof result === "string") {
          try {
            messages = JSON.parse(result);
          } catch {
            messages = [{ type: "log", text: result }];
          }
        } else if (Array.isArray(result)) {
          messages = result as Array<{ type: string; text: string }>;
        }

        return { success: true, messages, result };
      } catch (error: unknown) {
        const message = error instanceof Error ? error.message : String(error);
        logger?.error(`browser_console failed: ${message}`);
        return { success: false, error: message };
      }
    },
    getCookies: async ({ urls } = {}) => {
      try {
        // Playwright MCP doesn't expose a dedicated cookie tool, so we use
        // browser_run_code to call the Playwright context API directly.
        // This gets ALL cookies including httpOnly ones.
        const urlFilter =
          urls && urls.length > 0 ? JSON.stringify(urls) : "undefined";
        const code = `async (page) => { const cookies = await page.context().cookies(${urlFilter === "undefined" ? "" : urlFilter}); return cookies; }`;

        const result = await session.callTool(
          "browser_run_code",
          { code },
          abortSignal,
        );

        let cookies: Array<{
          name: string;
          value: string;
          domain: string;
          path: string;
          httpOnly: boolean;
          secure: boolean;
        }> = [];

        if (typeof result === "string") {
          // Playwright MCP wraps results as "### Result\n<value>\n\n### Ran Playwright code\n...".
          // Strip the prefix and any trailing Playwright output sections.
          const stripped = result
            .replace(/^###\s*Result\s*\n?/, "")
            .replace(/\n\n###[\s\S]*$/, "")
            .trim();
          try {
            const parsed = JSON.parse(stripped);
            if (Array.isArray(parsed)) {
              cookies = parsed;
            } else if (typeof parsed === "string") {
              cookies = JSON.parse(parsed);
            }
          } catch {
            const jsonMatch = stripped.match(/\[[\s\S]*\]/);
            if (jsonMatch) {
              try {
                cookies = JSON.parse(jsonMatch[0]);
              } catch {
                // Could not parse
              }
            }
          }
        } else if (Array.isArray(result)) {
          cookies = result as typeof cookies;
        } else if (
          result &&
          typeof result === "object" &&
          "cookies" in result
        ) {
          cookies = (result as { cookies: typeof cookies }).cookies;
        }

        const cookieHeader = cookies
          .map((c) => `${c.name}=${c.value}`)
          .join("; ");

        return {
          success: true,
          cookies,
          cookieHeader,
        };
      } catch (error: unknown) {
        const message = error instanceof Error ? error.message : String(error);
        logger?.error(`browser_get_cookies failed: ${message}`);
        return { success: false, error: message };
      }
    },
    drainObservedRequests: async () =>
      parseObservedRequestsResult(
        await session.callTool(
          "browser_run_code",
          { code: OBSERVED_REQUESTS_FUNCTION },
          abortSignal,
        ),
      ),
  };
}

/**
 * Create browser automation tools backed by a **dedicated** Playwright MCP
 * session. Every invocation spins up its own MCP child-process / browser so
 * that concurrent agents never share a browser context.
 *
 * @param targetUrl - Base target URL for context in descriptions
 * @param evidenceDir - Directory to save screenshots
 * @param mode - "pentest" for automated pentesting, "operator" for user-driven reconnaissance, "auth" for authentication flows
 * @param logger - Optional logger for error reporting
 * @param abortSignal - Optional abort signal for cleanup
 * @param headless - Override headless mode for this session (defaults to the
 *   value set by {@link setHeadlessMode}, which itself defaults to `true`)
 * @param userAgent - Override User-Agent for this session (defaults to the
 *   value set by {@link setUserAgent}). Passing `null` forces Chromium's
 *   built-in UA (useful if the default anti-bot UA is counter-productive).
 * @param viewportSize - Override viewport size (format `"WIDTH,HEIGHT"`) for
 *   this session (defaults to the value set by {@link setViewportSize}).
 *   Passing `null` forces Chromium's default viewport.
 * @param existingSession - When provided, browser tools reuse this
 *   already-constructed session instead of creating a new MCP child-process
 *   / Chromium instance. Used by sub-agents (e.g. workers spawned via
 *   `spawn_pentest_agent`) to inherit a parent's authenticated browser
 *   context. Headless / userAgent / viewportSize are ignored when an
 *   existing session is passed — those are baked into the session at
 *   construction time. Lifecycle: the caller that originally constructed
 *   the session owns disconnect, so `abortSignal` is NOT wired to disconnect
 *   when reusing a session.
 */
/**
 * Lazy per-member browser tool factories. Shared state (the MCP session,
 * evidence dir, mode descriptions) is built once per call; each member's
 * tool object is constructed only when its factory is invoked, so a
 * selection of one member never allocates sibling tool schemas.
 */
export function createBrowserToolFactories(
  targetUrl: string,
  evidenceDir: string,
  mode: BrowserToolMode = "pentest",
  logger?: Logger,
  abortSignal?: AbortSignal,
  headless?: boolean,
  userAgent?: string | null,
  viewportSize?: string | null,
  existingSession?: PlaywrightMcpSession,
  headerPolicy?: BrowserHeaderPolicy,
) {
  return createBackendBrowserToolFactories(
    createPlaywrightBrowserBackend(
      evidenceDir,
      logger,
      abortSignal,
      headless,
      userAgent,
      viewportSize,
      existingSession,
      headerPolicy,
    ),
    { targetUrl, mode },
  );
}

export function createBrowserTools(
  targetUrl: string,
  evidenceDir: string,
  mode: BrowserToolMode = "pentest",
  logger?: Logger,
  abortSignal?: AbortSignal,
  headless?: boolean,
  userAgent?: string | null,
  viewportSize?: string | null,
  existingSession?: PlaywrightMcpSession,
  headerPolicy?: BrowserHeaderPolicy,
) {
  const factories = createBrowserToolFactories(
    targetUrl,
    evidenceDir,
    mode,
    logger,
    abortSignal,
    headless,
    userAgent,
    viewportSize,
    existingSession,
    headerPolicy,
  );
  return {
    browser_navigate: factories.browser_navigate(),
    browser_snapshot: factories.browser_snapshot(),
    browser_screenshot: factories.browser_screenshot(),
    browser_click: factories.browser_click(),
    browser_fill: factories.browser_fill(),
    browser_evaluate: factories.browser_evaluate(),
    browser_console: factories.browser_console(),
    browser_get_cookies: factories.browser_get_cookies(),
  };
}
