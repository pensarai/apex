import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { runInNewContext } from "node:vm";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  collectPidsByEnvMarker,
  createBrowserTools,
  PlaywrightMcpSession,
  parseStorageStateResult,
  setViewportSize,
  transformScriptToFunction,
} from "./playwrightMcp";

describe("transformScriptToFunction", () => {
  describe("plain expressions", () => {
    it("wraps simple expression in arrow function", () => {
      expect(transformScriptToFunction("document.cookie")).toBe(
        "() => (document.cookie)",
      );
    });

    it("wraps complex expression", () => {
      expect(transformScriptToFunction("localStorage.getItem('token')")).toBe(
        "() => (localStorage.getItem('token'))",
      );
    });

    it("handles expression with whitespace", () => {
      expect(transformScriptToFunction("  document.title  ")).toBe(
        "() => (  document.title  )",
      );
    });
  });

  describe("function expressions", () => {
    it("passes through arrow function", () => {
      const fn = "() => document.cookie";
      expect(transformScriptToFunction(fn)).toBe(fn);
    });

    it("passes through arrow function with body", () => {
      const fn = "() => { return document.cookie; }";
      expect(transformScriptToFunction(fn)).toBe(fn);
    });

    it("passes through async arrow function", () => {
      const fn = "async () => fetch('/api')";
      expect(transformScriptToFunction(fn)).toBe(fn);
    });

    it("passes through function expression", () => {
      const fn = "function() { return document.cookie; }";
      expect(transformScriptToFunction(fn)).toBe(fn);
    });

    it("passes through async function expression", () => {
      const fn = "async function() { return await fetch('/api'); }";
      expect(transformScriptToFunction(fn)).toBe(fn);
    });

    it("handles arrow function with parameters", () => {
      const fn = "(a, b) => a + b";
      expect(transformScriptToFunction(fn)).toBe(fn);
    });
  });

  describe("IIFEs", () => {
    it("extracts function from simple arrow IIFE", () => {
      const iife = "(() => document.cookie)()";
      expect(transformScriptToFunction(iife)).toBe("() => document.cookie");
    });

    it("extracts function from arrow IIFE with body", () => {
      const iife = `(() => {
  const tokens = {};
  return tokens;
})()`;
      const expected = `() => {
  const tokens = {};
  return tokens;
}`;
      expect(transformScriptToFunction(iife)).toBe(expected);
    });

    it("extracts function from complex arrow IIFE (from bug report)", () => {
      const iife = `(() => {
  const tokens = {};
  const keys = ['token', 'access_token', 'accessToken', 'auth_token', 'jwt', 'id_token'];
  keys.forEach(key => {
    const lsVal = localStorage.getItem(key);
    const ssVal = sessionStorage.getItem(key);
    if (lsVal) tokens[key + '_localStorage'] = lsVal;
    if (ssVal) tokens[key + '_sessionStorage'] = ssVal;
  });
  return JSON.stringify(tokens, null, 2);
})()
`;
      const result = transformScriptToFunction(iife);
      expect(result).toContain("() => {");
      expect(result).toContain("const tokens = {};");
      expect(result).toContain("return JSON.stringify(tokens, null, 2);");
      expect(result).not.toContain(")()");
    });

    it("extracts function from async arrow IIFE", () => {
      const iife = "(async () => await fetch('/api'))()";
      expect(transformScriptToFunction(iife)).toBe(
        "async () => await fetch('/api')",
      );
    });

    it("extracts function from function IIFE", () => {
      const iife = "(function() { return document.cookie; })()";
      expect(transformScriptToFunction(iife)).toBe(
        "function() { return document.cookie; }",
      );
    });

    it("extracts function from async function IIFE", () => {
      const iife = "(async function() { return await fetch('/api'); })()";
      expect(transformScriptToFunction(iife)).toBe(
        "async function() { return await fetch('/api'); }",
      );
    });

    it("handles IIFE with trailing semicolon", () => {
      const iife = "(() => document.cookie)();";
      expect(transformScriptToFunction(iife)).toBe("() => document.cookie");
    });

    it("handles IIFE with whitespace in invocation", () => {
      const iife = "(() => document.cookie)(  )";
      expect(transformScriptToFunction(iife)).toBe("() => document.cookie");
    });

    it("handles IIFE with trailing whitespace", () => {
      const iife = "(() => document.cookie)()   ";
      expect(transformScriptToFunction(iife)).toBe("() => document.cookie");
    });
  });

  describe("edge cases", () => {
    it("handles function that returns a function call", () => {
      const fn = "() => doSomething()";
      expect(transformScriptToFunction(fn)).toBe(fn);
    });

    it("does not mis-identify function call as IIFE", () => {
      const expr = "myFunction()";
      expect(transformScriptToFunction(expr)).toBe("() => (myFunction())");
    });

    it("handles JSON stringify in expression", () => {
      const expr = "JSON.stringify({a: 1})";
      expect(transformScriptToFunction(expr)).toBe(
        "() => (JSON.stringify({a: 1}))",
      );
    });

    it("handles empty parentheses expression", () => {
      const expr = "()";
      expect(transformScriptToFunction(expr)).toBe("()");
    });
  });
});

describe("PlaywrightMcpSession — constructor defaults", () => {
  // Internal field accessor — we don't want to expose getters publicly,
  // but the defaults invariant is important enough to assert directly.
  type InternalShape = {
    headless: boolean;
    userAgent: string | undefined;
    viewportSize: string | undefined;
    display: string | undefined;
    engine: string;
  };

  it("defaults to headless + desktop UA + 1920x1080 when constructed with no args and no display (regression: don't fall back to Chromium's tiny default viewport)", () => {
    // The headless default is DISPLAY-aware (headed when a virtual display is
    // present), so pin DISPLAY off to assert the no-display contract
    // deterministically regardless of the host environment.
    const originalDisplay = process.env.DISPLAY;
    delete process.env.DISPLAY;
    try {
      const session = new PlaywrightMcpSession() as unknown as InternalShape;
      expect(session.headless).toBe(true);
      expect(session.viewportSize).toBe("1920,1080");
      expect(session.userAgent).toContain("Chrome/");
      expect(session.engine).toBe("camoufox");
    } finally {
      if (originalDisplay === undefined) delete process.env.DISPLAY;
      else process.env.DISPLAY = originalDisplay;
    }
  });

  it("uses explicit values when provided", () => {
    const session = new PlaywrightMcpSession({
      headless: false,
      userAgent: "MyAgent/1.0",
      viewportSize: "800,600",
      engine: "chrome",
    }) as unknown as InternalShape;
    expect(session.headless).toBe(false);
    expect(session.userAgent).toBe("MyAgent/1.0");
    expect(session.viewportSize).toBe("800,600");
    expect(session.engine).toBe("chrome");
  });

  it("launches Chrome without the Chromium sandbox so it starts as root", async () => {
    const session = new PlaywrightMcpSession({
      headless: true,
      engine: "chrome",
    }) as unknown as {
      buildMcpLaunch(id: string): Promise<{
        cfg: { browser: { launchOptions: Record<string, unknown> } };
      }>;
    };
    const { cfg } = await session.buildMcpLaunch("test");
    expect(cfg.browser.launchOptions.channel).toBe("chrome");
    expect(cfg.browser.launchOptions.chromiumSandbox).toBe(false);
  });

  it("keeps scoped credentials out of global context options", async () => {
    const session = new PlaywrightMcpSession({
      engine: "chrome",
      headerPolicy: {
        allowedHosts: ["example.com"],
        allowedPorts: [443],
        headers: { "X-Scoped-Secret": "secret" },
      },
    }) as unknown as {
      buildMcpLaunch(id: string): Promise<{ cfg: unknown }>;
    };

    const { cfg } = await session.buildMcpLaunch("test");
    expect(JSON.stringify(cfg)).not.toContain("extraHTTPHeaders");
    expect(JSON.stringify(cfg)).not.toContain("X-Scoped-Secret");
  });

  it("installs scoped header routing through browser_run_code", async () => {
    const session = new PlaywrightMcpSession({
      headerPolicy: {
        allowedHosts: ["example.com"],
        allowedPorts: [443],
        headers: { "X-Scoped-Secret": "secret" },
      },
    });
    const callTool = vi.fn(async (_request: unknown) => ({}));
    const internal = session as unknown as {
      installHeaderRoute(client: { callTool: typeof callTool }): Promise<void>;
    };

    await internal.installHeaderRoute({ callTool });

    expect(callTool).toHaveBeenCalledTimes(1);
    const request = callTool.mock.calls[0]?.[0] as unknown as {
      name: string;
      arguments: { code: string };
    };
    expect(request.name).toBe("browser_run_code");
    expect(request.arguments.code).toContain("context.route('**/*'");
    expect(request.arguments.code).toContain("X-Scoped-Secret");
    expect(request.arguments.code).toContain("maxRedirects: 0");
    expect(request.arguments.code).not.toContain("extraHTTPHeaders");
  });

  it("treats explicit null as 'opt out of the default' (let Chromium pick its built-in)", () => {
    const session = new PlaywrightMcpSession({
      headless: true,
      userAgent: null,
      viewportSize: null,
    }) as unknown as InternalShape;
    expect(session.userAgent).toBeUndefined();
    expect(session.viewportSize).toBeUndefined();
  });

  describe("DISPLAY-aware headless default", () => {
    const originalDisplay = process.env.DISPLAY;
    afterEach(() => {
      if (originalDisplay === undefined) delete process.env.DISPLAY;
      else process.env.DISPLAY = originalDisplay;
    });

    it("defaults to headed when a virtual display is present and no explicit headless is given", () => {
      process.env.DISPLAY = ":1";
      const session = new PlaywrightMcpSession() as unknown as InternalShape;
      expect(session.headless).toBe(false);
    });

    it("defaults to headless when no display is present", () => {
      delete process.env.DISPLAY;
      const session = new PlaywrightMcpSession() as unknown as InternalShape;
      expect(session.headless).toBe(true);
    });

    it("respects an explicit headless=true even when a display is present", () => {
      process.env.DISPLAY = ":1";
      const session = new PlaywrightMcpSession({
        headless: true,
      }) as unknown as InternalShape;
      expect(session.headless).toBe(true);
    });

    it("an explicit display option defaults to headed and overrides process.env.DISPLAY", () => {
      // Pin the process-wide display to a different value (or absent) to prove
      // the per-session option wins — this is what lets concurrent headed
      // sessions in one process each target their own virtual desktop.
      process.env.DISPLAY = ":1";
      const session = new PlaywrightMcpSession({
        display: ":11",
      }) as unknown as InternalShape;
      expect(session.display).toBe(":11");
      expect(session.headless).toBe(false);
    });

    it("falls back to process.env.DISPLAY when no explicit display is given", () => {
      process.env.DISPLAY = ":7";
      const session = new PlaywrightMcpSession() as unknown as InternalShape;
      expect(session.display).toBe(":7");
    });

    it("an explicit display still yields headed even with no process-wide display", () => {
      delete process.env.DISPLAY;
      const session = new PlaywrightMcpSession({
        display: ":12",
      }) as unknown as InternalShape;
      expect(session.display).toBe(":12");
      expect(session.headless).toBe(false);
    });
  });

  describe("display-tier viewport defaults", () => {
    const originalDisplay = process.env.DISPLAY;
    afterEach(() => {
      if (originalDisplay === undefined) delete process.env.DISPLAY;
      else process.env.DISPLAY = originalDisplay;
      setViewportSize("1920,1080");
    });

    it("defaults endpoint-tier displays (:10+) to 1280x720", () => {
      delete process.env.DISPLAY;
      const session = new PlaywrightMcpSession({
        display: ":11",
      }) as unknown as InternalShape;
      expect(session.viewportSize).toBe("1280,720");
    });

    it("defaults computer-use displays (:0–:9) to 1920x1080", () => {
      delete process.env.DISPLAY;
      const session = new PlaywrightMcpSession({
        display: ":0",
      }) as unknown as InternalShape;
      expect(session.viewportSize).toBe("1920,1080");
    });

    it("uses process.env.DISPLAY for the tier when no explicit display is given", () => {
      process.env.DISPLAY = ":12";
      const session = new PlaywrightMcpSession() as unknown as InternalShape;
      expect(session.viewportSize).toBe("1280,720");
    });

    it("lets an explicit viewportSize win over the display-tier default", () => {
      const session = new PlaywrightMcpSession({
        display: ":11",
        viewportSize: "800,600",
      }) as unknown as InternalShape;
      expect(session.viewportSize).toBe("800,600");
    });
  });

  it("falls back to a hardcoded 1920x1080 floor for viewport even if the module default was cleared (regression: don't ship a Chromium-tiny viewport just because someone called setViewportSize(undefined))", () => {
    const original = "1920,1080";
    try {
      setViewportSize(undefined);
      const session = new PlaywrightMcpSession() as unknown as InternalShape;
      expect(session.viewportSize).toBe("1920,1080");
    } finally {
      // Restore the module default for any subsequent test.
      setViewportSize(original);
    }
  });
});

const FAKE_SERVER = fileURLToPath(
  new URL("../mcpConnectors/testfixtures/fakeMcpServer.ts", import.meta.url),
);
const LAUNCH_ENV = "PENSAR_BROWSER_LAUNCH_ID";

type Launch = { launchId: string };
type SessionInternals = {
  launch: Launch | null;
  prepareLaunch: (launch: Launch) => Promise<unknown>;
  shutDown: (launch: Launch) => Promise<void>;
};

/** Runs the session's MCP server as the fake server in `mode`, marked like a real launch. */
function useFakeServer(
  session: PlaywrightMcpSession,
  mode: string,
  ...args: string[]
) {
  return vi
    .spyOn(session as unknown as SessionInternals, "prepareLaunch")
    .mockImplementation(async (launch) => ({
      transport: "stdio",
      command: process.execPath,
      args: [FAKE_SERVER, mode, ...args],
      env: { [LAUNCH_ENV]: launch.launchId },
    }));
}

function isRunning(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

function killPids(pids: number[]) {
  for (const pid of pids) {
    try {
      process.kill(pid, "SIGKILL");
    } catch {
      /* already gone */
    }
  }
}

describe("PlaywrightMcpSession on the shared MCP connection", () => {
  const sessions: PlaywrightMcpSession[] = [];
  let dir: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "apex-pw-session-"));
  });

  afterEach(async () => {
    await Promise.all(sessions.splice(0).map((s) => s.disconnect()));
    rmSync(dir, { recursive: true, force: true });
  });

  const newSession = () => {
    const session = new PlaywrightMcpSession();
    sessions.push(session);
    return session;
  };

  const browserPid = async (pidFile: string) => {
    await vi.waitFor(() => expect(existsSync(pidFile)).toBe(true));
    return Number(readFileSync(pidFile, "utf8"));
  };

  it("starts the server on the first call and stops it on disconnect", async () => {
    const session = newSession();
    useFakeServer(session, "ok");
    expect(session.isConnected()).toBe(false);

    expect(await session.callTool("echo", { text: "up" })).toBe("up");
    expect(session.isConnected()).toBe(true);
    const pid = Number(await session.callTool("pid", {}));

    await session.disconnect();
    expect(session.isConnected()).toBe(false);
    await vi.waitFor(() => expect(isRunning(pid)).toBe(false));
  });

  it("rejects a call whose server fails to start, then relaunches on the next", async () => {
    const session = newSession();
    const launch = useFakeServer(session, "crash");

    await expect(session.callTool("echo", { text: "up" })).rejects.toThrow();
    expect(session.isConnected()).toBe(false);

    launch.mockRestore();
    useFakeServer(session, "ok");
    expect(await session.callTool("echo", { text: "again" })).toBe("again");
  });

  it("relaunches a server that went away before the next call", async () => {
    const session = newSession();
    useFakeServer(session, "ok");
    const first = Number(await session.callTool("pid", {}));
    await session.callTool("quit", {});
    await vi.waitFor(() => expect(session.isConnected()).toBe(false));

    const second = Number(await session.callTool("pid", {}));
    expect(second).not.toBe(first);
  });

  // Regression: a wedged Playwright MCP child made close() hang forever, and
  // disconnect() with it, stranding an endpoint that had already finished.
  it("disconnects within the close bound when the server ignores stdin closing and SIGTERM", async () => {
    const session = newSession();
    const pidFile = join(dir, "browser.pid");
    useFakeServer(session, "browser-stubborn", pidFile);
    const pid = Number(await session.callTool("pid", {}));
    const browser = await browserPid(pidFile);

    const started = Date.now();
    await session.disconnect();
    expect(Date.now() - started).toBeLessThan(8_000);
    await vi.waitFor(() => {
      expect(isRunning(pid)).toBe(false);
      expect(isRunning(browser)).toBe(false);
    });
  });

  // Regression: killing only the MCP node orphaned the browser it launched,
  // leaking it until the sandbox ran out of memory.
  it("kills the browser the server started, not only the server", async () => {
    const session = newSession();
    const pidFile = join(dir, "browser.pid");
    useFakeServer(session, "browser", pidFile);
    await session.callTool("echo", { text: "up" });
    const browser = await browserPid(pidFile);
    expect(isRunning(browser)).toBe(true);

    await session.disconnect();
    await vi.waitFor(() => expect(isRunning(browser)).toBe(false));
  });

  // Regression: when the MCP node exits unexpectedly its browser reparents to
  // init, out of reach of any process-tree kill; the launch marker still finds it.
  (existsSync("/proc/self") ? it : it.skip)(
    "reaps the browser by its launch marker when the server dies on its own",
    async () => {
      const session = newSession();
      const pidFile = join(dir, "browser.pid");
      useFakeServer(session, "browser", pidFile);
      await session.callTool("echo", { text: "up" });
      const browser = await browserPid(pidFile);

      await session.callTool("quit", {});
      try {
        await vi.waitFor(() => expect(isRunning(browser)).toBe(false), {
          timeout: 5_000,
        });
        expect(session.isConnected()).toBe(false);
      } finally {
        killPids([browser]);
      }
    },
  );

  it("does nothing on disconnect when it never launched", async () => {
    await expect(newSession().disconnect()).resolves.toBeUndefined();
  });
});

// Regression: when the MCP node exits unexpectedly its Camoufox reparents to
// init, so no ancestry lookup can reach it — ~1.5 GiB stranded per occurrence
// until the sandbox OOM'd. The env marker survives reparenting.
describe("collectPidsByEnvMarker — orphan reaping", () => {
  const hasProc = existsSync("/proc/self");
  const ENV_KEY = "PENSAR_BROWSER_LAUNCH_ID";

  /** `sh` backgrounds a sleep then exits, orphaning it as a dying node orphans
   *  Camoufox. Returns the (now dead) parent pid. */
  const spawnOrphan = async (marker: string): Promise<number> => {
    const parent = spawn("sh", ["-c", "sleep 30 &"], {
      stdio: "ignore",
      env: { ...process.env, [ENV_KEY]: marker },
    });
    await new Promise((r) => setTimeout(r, 500));
    return parent.pid!;
  };

  (hasProc ? it : it.skip)(
    "finds an orphan by marker after its parent is gone",
    async () => {
      const marker = `test-${process.pid}-${Date.now()}`;
      const parentPid = await spawnOrphan(marker);
      try {
        expect(
          collectPidsByEnvMarker(ENV_KEY, marker).length,
        ).toBeGreaterThanOrEqual(1);
      } finally {
        killPids([parentPid, ...collectPidsByEnvMarker(ENV_KEY, marker)]);
      }
    },
  );

  // A relaunch replaces the session's launch. If teardown swept "whatever is
  // current" rather than its own launch, a late teardown of the previous one
  // would kill the freshly launched browser.
  (hasProc ? it : it.skip)(
    "sweeps only the launch it was given, leaving a newer launch alone",
    async () => {
      const oldMarker = `gen1-${process.pid}-${Date.now()}`;
      const newMarker = `gen2-${process.pid}-${Date.now()}`;
      const oldPid = await spawnOrphan(oldMarker);
      const newPid = await spawnOrphan(newMarker);
      try {
        const session =
          new PlaywrightMcpSession() as unknown as SessionInternals;
        session.launch = { launchId: newMarker };
        await session.shutDown({ launchId: oldMarker });

        await new Promise((r) => setTimeout(r, 400));
        expect(collectPidsByEnvMarker(ENV_KEY, oldMarker)).toEqual([]);
        expect(
          collectPidsByEnvMarker(ENV_KEY, newMarker).length,
        ).toBeGreaterThanOrEqual(1);
      } finally {
        killPids([
          oldPid,
          newPid,
          ...collectPidsByEnvMarker(ENV_KEY, oldMarker),
          ...collectPidsByEnvMarker(ENV_KEY, newMarker),
        ]);
      }
    },
  );

  (hasProc ? it : it.skip)("does not match an unrelated marker value", () => {
    expect(collectPidsByEnvMarker(ENV_KEY, `absent-${Date.now()}`)).toEqual([]);
  });
});

describe("parseStorageStateResult", () => {
  it("returns null for null/undefined input", () => {
    expect(parseStorageStateResult(null)).toBeNull();
    expect(parseStorageStateResult(undefined)).toBeNull();
  });

  it("parses the Playwright-MCP wrapped string format", () => {
    const wrapped = `### Result\n{"cookies":[{"name":"a","value":"b","domain":"x","path":"/"}],"origins":[]}\n\n### Ran Playwright code\nfoo`;
    const out = parseStorageStateResult(wrapped);
    expect(out).not.toBeNull();
    expect(out?.cookies[0].name).toBe("a");
    expect(out?.origins).toEqual([]);
  });

  it("falls back to a regex JSON extract for unwrapped strings", () => {
    const raw = `garbage prefix {"cookies":[],"origins":[{"origin":"https://x","localStorage":[]}]} trailing`;
    const out = parseStorageStateResult(raw);
    expect(out).not.toBeNull();
    expect(out?.origins[0].origin).toBe("https://x");
  });

  it("accepts a pre-parsed object directly", () => {
    const obj = { cookies: [], origins: [] };
    expect(parseStorageStateResult(obj)).toEqual(obj);
  });

  it("rejects objects without a cookies field", () => {
    expect(parseStorageStateResult({ foo: 1 })).toBeNull();
  });

  it("rejects strings that are not valid JSON storageState payloads", () => {
    expect(parseStorageStateResult("totally not json")).toBeNull();
  });
});

describe("createBrowserTools — shared session reuse", () => {
  let evidenceDir: string;

  beforeEach(() => {
    evidenceDir = mkdtempSync(join(tmpdir(), "apex-pw-test-"));
  });

  afterEach(() => {
    rmSync(evidenceDir, { recursive: true, force: true });
  });

  it("reuses an existing PlaywrightMcpSession when one is provided", async () => {
    const sharedSession = new PlaywrightMcpSession();
    const callTool = vi
      .spyOn(sharedSession, "callTool")
      // biome-ignore lint/suspicious/noExplicitAny: stubbing a private MCP transport for the test.
      .mockResolvedValue({ ok: true } as any);

    const tools = createBrowserTools(
      "https://example.com",
      evidenceDir,
      "operator",
      undefined,
      undefined,
      undefined,
      undefined,
      undefined,
      sharedSession,
    );

    // Invoke a browser tool; it should call through to the SHARED session.
    await tools.browser_navigate.execute?.(
      { url: "https://example.com/login", toolCallDescription: "test" },
      // biome-ignore lint/suspicious/noExplicitAny: ai-sdk ToolCallOptions is opaque and irrelevant for this test.
      { toolCallId: "tc1", messages: [], abortSignal: undefined } as any,
    );

    expect(callTool).toHaveBeenCalledTimes(1);
    expect(callTool).toHaveBeenCalledWith(
      "browser_navigate",
      { url: "https://example.com/login" },
      undefined,
    );
  });

  it("captureStorageState returns null when the session has never connected", async () => {
    const session = new PlaywrightMcpSession();
    expect(session.isConnected()).toBe(false);
    const state = await session.captureStorageState();
    expect(state).toBeNull();
  });

  it("captureStorageState parses a Playwright-MCP wrapped storageState response", async () => {
    const session = new PlaywrightMcpSession();
    vi.spyOn(session, "isConnected").mockReturnValue(true);

    const wrapped = `### Result\n${JSON.stringify({
      cookies: [
        {
          name: "session",
          value: "abc123",
          domain: "example.com",
          path: "/",
          httpOnly: true,
          secure: true,
          sameSite: "Lax" as const,
        },
      ],
      origins: [
        {
          origin: "https://example.com",
          localStorage: [{ name: "uid", value: "alice" }],
        },
      ],
    })}\n\n### Ran Playwright code\nawait page.context().storageState()`;

    vi.spyOn(session, "callTool").mockResolvedValue(wrapped);

    const state = await session.captureStorageState();
    expect(state).not.toBeNull();
    expect(state?.cookies).toHaveLength(1);
    expect(state?.cookies[0].name).toBe("session");
    expect(state?.origins).toHaveLength(1);
    expect(state?.origins[0].localStorage[0].value).toBe("alice");
  });

  it("seedStorageState forwards cookies + origins into a browser_run_code call", async () => {
    const session = new PlaywrightMcpSession();
    // Skip the real MCP spawn — seedStorageState calls initialize first.
    vi.spyOn(session, "initialize").mockResolvedValue({} as never);
    const callSpy = vi
      .spyOn(session, "callTool")
      .mockResolvedValue("### Result\ntrue\n\n### Ran Playwright code");

    const state = {
      cookies: [
        {
          name: "session",
          value: "tok",
          domain: "example.com",
          path: "/",
          httpOnly: false,
          secure: true,
          sameSite: "Lax" as const,
        },
      ],
      origins: [
        {
          origin: "https://example.com",
          localStorage: [{ name: "uid", value: "alice" }],
        },
      ],
    };

    await session.seedStorageState(state);

    expect(callSpy).toHaveBeenCalledTimes(1);
    const [toolName, args] = callSpy.mock.calls[0] as [
      string,
      { code: string },
    ];
    expect(toolName).toBe("browser_run_code");
    // The injected code carries the cookies + localStorage payload verbatim.
    expect(args.code).toContain('"name":"session"');
    expect(args.code).toContain('"uid"');
    expect(args.code).toContain("addCookies");
    expect(args.code).not.toContain("addInitScript");
  });

  it("rejects invalid storage origins before starting a browser", async () => {
    const session = new PlaywrightMcpSession();
    const initialize = vi
      .spyOn(session, "initialize")
      .mockResolvedValue({} as never);
    vi.spyOn(session, "callTool").mockResolvedValue(true);
    await expect(
      session.seedStorageState({
        cookies: [],
        origins: [
          {
            origin: "file:///tmp",
            localStorage: [{ name: "role", value: "test" }],
          },
        ],
      }),
    ).rejects.toThrow("Invalid browser storage origin");
    expect(initialize).not.toHaveBeenCalled();
  });

  it("does not accept an unconfirmed restore or expose the MCP response", async () => {
    const session = new PlaywrightMcpSession();
    vi.spyOn(session, "initialize").mockResolvedValue({} as never);
    vi.spyOn(session, "callTool").mockResolvedValue(
      "### Error\nprivate test value",
    );
    await expect(
      session.seedStorageState({ cookies: [], origins: [] }),
    ).rejects.toThrow(/^Browser storage restoration failed$/);
  });

  const chrome =
    process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH ??
    "/usr/local/bin/google-chrome";

  it.runIf(existsSync(chrome))(
    "restores storage once per origin without undoing later changes or logout",
    async () => {
      const { chromium } = await import("playwright-core");
      const browser = await chromium.launch({
        executablePath: chrome,
        headless: true,
      });
      try {
        const context = await browser.newContext();
        const page = await context.newPage();
        const requests: string[] = [];
        await context.route("**/*", async (route) => {
          requests.push(route.request().url());
          await route.fulfill({
            contentType: "text/html",
            body: "<html></html>",
          });
        });
        const session = new PlaywrightMcpSession();
        vi.spyOn(session, "initialize").mockResolvedValue({} as never);
        vi.spyOn(session, "callTool").mockImplementation(async (_, args) =>
          runInNewContext(`(${args.code})`, { URL })(page),
        );
        const first = "https://first.invalid";
        const second = "https://second.invalid";
        await session.seedStorageState({
          cookies: [],
          origins: [first, second].map((origin) => ({
            origin,
            localStorage: [{ name: "role", value: origin }],
          })),
        });
        expect(requests).toEqual([]);
        expect(context.pages()).toHaveLength(1);
        const read = () => page.evaluate(() => localStorage.getItem("role"));
        await page.goto(first);
        expect(await read()).toBe(first);
        await page.evaluate(() => localStorage.setItem("role", "changed"));
        await page.goto(second);
        expect(await read()).toBe(second);
        await page.goto(first);
        expect(await read()).toBe("changed");
        await page.evaluate(() => localStorage.clear());
        await page.reload();
        expect(await read()).toBeNull();
      } finally {
        await browser.close();
      }
    },
  );

  it("does not register an abort handler that would tear down a borrowed session", async () => {
    const sharedSession = new PlaywrightMcpSession();
    const disconnectSpy = vi
      .spyOn(sharedSession, "disconnect")
      .mockResolvedValue(undefined);

    const controller = new AbortController();

    createBrowserTools(
      "https://example.com",
      evidenceDir,
      "operator",
      undefined,
      controller.signal,
      undefined,
      undefined,
      undefined,
      sharedSession,
    );

    // Aborting the SUB-AGENT's signal must NOT disconnect the parent's
    // shared browser session — only the original owner is allowed to
    // tear it down.
    controller.abort();
    // Give the (non-)abort listener a chance to fire.
    await new Promise((r) => setTimeout(r, 5));

    expect(disconnectSpy).not.toHaveBeenCalled();
  });
});
