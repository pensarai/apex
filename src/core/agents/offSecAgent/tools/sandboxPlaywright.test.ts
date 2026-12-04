import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { localTraffic } from "../../../tools/backends/traffic";
import { createBrowserToolset } from "./browserTools";
import type { SandboxExecutionResult, UnifiedSandbox } from "./sandbox";
import {
  createSandboxBrowserTools,
  installSandboxPlaywright,
  SandboxBrowserBackend,
} from "./sandboxPlaywright";
import type { ToolContext } from "./types";

const RESULT_START = "__PW_RESULT__";
const RESULT_END = "__PW_END__";
const SANDBOX_ACTION_PATH = "/opt/sandbox-playwright/pw_action.js";

function ok(stdout = "OK"): SandboxExecutionResult {
  return { stdout, stderr: "", exitCode: 0, success: true };
}

/**
 * A fake sandbox: installation/setup probes report ready, and any script
 * execution (`pw_action.js`) resolves with `scriptResult` wrapped in the
 * real result markers `runPlaywrightScript` parses.
 */
function makeFakeSandbox(scriptResult: unknown): {
  sandbox: UnifiedSandbox;
  commands: string[];
} {
  const commands: string[] = [];
  const sandbox: UnifiedSandbox = {
    type: "linux",
    execute: vi.fn(async (command: string) => {
      commands.push(command);
      if (command.includes("pw_action.js")) {
        return ok(
          `${RESULT_START}${JSON.stringify(scriptResult)}${RESULT_END}`,
        );
      }
      return ok();
    }),
  };
  return { sandbox, commands };
}

function makeCtx(sandbox: UnifiedSandbox, rootPath: string): ToolContext {
  return {
    session: { rootPath },
    target: "https://target.example",
    sandbox,
  } as unknown as ToolContext;
}

function generatedPlaywrightScript(commands: string[]): string {
  const action = commands.find((command) =>
    command.includes(`${SANDBOX_ACTION_PATH}`),
  );
  const encoded = action?.match(/echo "([^"]+)" \| base64 -d/)?.[1];
  if (!encoded) throw new Error("missing generated Playwright script");
  return Buffer.from(encoded, "base64").toString("utf8");
}

describe("SandboxBrowserBackend", () => {
  let rootPath: string;

  beforeEach(() => {
    rootPath = mkdtempSync(join(tmpdir(), "apex-sandbox-browser-"));
  });

  afterEach(() => {
    rmSync(rootPath, { recursive: true, force: true });
    vi.restoreAllMocks();
  });

  it.each([
    "missing",
    "malformed",
    "quota",
    "overflow",
  ] as const)("reports %s capture without exposing the private transfer", async (failure) => {
    const { sandbox } = makeFakeSandbox({ success: true });
    const ctx = makeCtx(sandbox, rootPath);
    ctx.session.targets = ["https://target.example"];
    ctx.session.config = { traffic: { enabled: true } };
    const store = localTraffic(ctx);
    if (!store) throw new Error("Missing store");
    if (failure === "quota")
      vi.spyOn(store, "capture").mockResolvedValue({ state: "degraded" });
    vi.mocked(sandbox.execute).mockImplementation(async (command) => {
      if (!command.includes("pw_action.js")) return ok();
      const script = generatedPlaywrightScript([command]);
      const marker = script.match(/__APEX_TRAFFIC_[a-f0-9-]+__/)?.[0];
      if (!marker) throw new Error("Missing private marker");
      const payload =
        failure === "malformed"
          ? "invalid-json"
          : JSON.stringify({
              records: [
                {
                  source: "browser",
                  url: "https://target.example/api",
                  method: "GET",
                  responseBody: "private-transfer-body",
                  status: 200,
                },
              ],
              dropped: failure === "overflow" ? 7 : 0,
            });
      return ok(
        `${failure === "missing" ? "" : marker + Buffer.from(payload).toString("base64") + marker}${RESULT_START}{"success":true}${RESULT_END}`,
      );
    });
    const result = await SandboxBrowserBackend(ctx).navigate(
      "https://target.example",
    );
    expect(result.success).toBe(true);
    expect(JSON.stringify(result)).not.toContain("private-transfer-body");
    expect(JSON.stringify(result)).not.toContain("__APEX_TRAFFIC_");
    expect((await store.search({})).health).toContain("degraded");
    expect(result).toHaveProperty(
      "traffic.state",
      failure === "overflow" || failure === "quota" ? "partial" : "degraded",
    );
  });

  it.each([
    "public",
    "harness",
  ] as const)("%s tool factory uses the sandbox backend for screenshot evidence", async (entry) => {
    const png = Buffer.from("shared-factory-evidence");
    const { sandbox, commands } = makeFakeSandbox({
      success: true,
      data: png.toString("base64"),
    });
    const ctx = makeCtx(sandbox, rootPath);
    const tools =
      entry === "public"
        ? createSandboxBrowserTools(ctx)
        : createBrowserToolset(ctx);
    const result = await tools.browser_screenshot.execute?.(
      { filename: "proof", toolCallDescription: "capture" },
      { toolCallId: "proof", messages: [] },
    );
    if (!result || Symbol.asyncIterator in result || !result.path)
      throw new Error("missing evidence result");
    expect(result.path.startsWith(join(rootPath, "evidence"))).toBe(true);
    expect(readFileSync(result.path)).toEqual(png);
    expect(commands.some((command) => command.includes("pw_action.js"))).toBe(
      true,
    );
  });

  it("navigates through the sandbox and never calls the host network", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const { sandbox, commands } = makeFakeSandbox({
      success: true,
      url: "https://target.example/dashboard",
      title: "Dashboard",
    });
    const backend = SandboxBrowserBackend(makeCtx(sandbox, rootPath));

    const result = await backend.navigate("https://target.example/dashboard");

    expect(result).toEqual({
      success: true,
      url: "https://target.example/dashboard",
      title: "Dashboard",
    });
    expect(commands.some((c) => c.includes("pw_action.js"))).toBe(true);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("leaves page traffic to the tool policy instead of aborting it in the browser", async () => {
    const { sandbox, commands } = makeFakeSandbox({
      success: true,
      url: "https://target.example/dashboard",
      title: "Dashboard",
    });
    const ctx = makeCtx(sandbox, rootPath);
    ctx.session.config = {
      scopeConstraints: {
        strictScope: true,
        allowedHosts: ["target.example", "*.assets.example"],
        allowedPorts: [443, 8443],
      },
    };

    await SandboxBrowserBackend(ctx).navigate(
      "https://target.example/dashboard",
    );

    const script = generatedPlaywrightScript(commands);
    expect(script).not.toContain("route.abort");
    expect(script).not.toContain("EnforceScope");
    expect(script).toContain("serviceWorkers: 'block'");
  });

  it("routes scoped headers per request instead of configuring them globally", async () => {
    const { sandbox, commands } = makeFakeSandbox({
      success: true,
      url: "https://target.example/dashboard",
      title: "Dashboard",
    });
    const ctx = makeCtx(sandbox, rootPath);
    ctx.session.config = {
      headers: { "X-Session-Secret": "session-secret" },
    } as NonNullable<ToolContext["session"]["config"]>;
    ctx.session.credentialManager = {
      listCredentialsWithHeaders: () => [
        {
          tokens: {
            customHeaders: {
              "X-Credential-Secret": "credential-secret",
            },
          },
        },
      ],
    } as unknown as ToolContext["session"]["credentialManager"];
    const backend = SandboxBrowserBackend(ctx);

    await backend.navigate("https://target.example/dashboard");

    const command = commands.find((item) => item.includes("pw_action.js"));
    const encoded = command?.match(/echo "([^"]+)" \| base64 -d/)?.[1];
    const script = encoded
      ? Buffer.from(encoded, "base64").toString("utf8")
      : "";
    expect(script).toContain("context.route('**/*'");
    expect(script).toContain("X-Session-Secret");
    expect(script).toContain("X-Credential-Secret");
    expect(script).toContain("maxRedirects: 0");
    expect(script).toContain("await route.fulfill({ response })");
    expect(script).not.toContain("extraHTTPHeaders");
  });

  it("rejects direct out-of-scope navigation before launching a browser", async () => {
    const { sandbox, commands } = makeFakeSandbox({ success: true });
    const backend = SandboxBrowserBackend(makeCtx(sandbox, rootPath));

    await expect(
      backend.navigate("https://outside.example.net/"),
    ).rejects.toThrow(/Scope violation/);
    expect(commands.some((item) => item.includes("pw_action.js"))).toBe(false);
  });

  it("surfaces a failed sandbox script as a result, not a throw", async () => {
    const { sandbox } = makeFakeSandbox({
      success: false,
      error: "net::ERR_CONNECTION_REFUSED",
    });
    const backend = SandboxBrowserBackend(makeCtx(sandbox, rootPath));

    const result = await backend.navigate("https://target.example/down");

    expect(result.success).toBe(false);
    expect(result.error).toBe("net::ERR_CONNECTION_REFUSED");
  });

  it("decodes a screenshot's base64 payload onto the host evidence dir", async () => {
    const png = Buffer.from("fake-png-bytes");
    const { sandbox } = makeFakeSandbox({
      success: true,
      data: png.toString("base64"),
      sandboxPath: "/tmp/evidence/shot.png",
    });
    const backend = SandboxBrowserBackend(makeCtx(sandbox, rootPath));

    const result = await backend.screenshot({ filename: "login-page" });

    expect(result.success).toBe(true);
    const path = result.path;
    if (!path) throw new Error("expected a screenshot path");
    expect(existsSync(path)).toBe(true);
    expect(readFileSync(path)).toEqual(png);
  });

  it("reuses one setup across calls on the same backend instance", async () => {
    const { sandbox, commands } = makeFakeSandbox({ success: true, url: "x" });
    const backend = SandboxBrowserBackend(makeCtx(sandbox, rootPath));

    // The fake sandbox reports every command successful, so the baked-env
    // detection (checked before the pw_check.js fallback) short-circuits
    // the install check — its command is what should be cached, run once.
    await backend.navigate("https://target.example/a");
    const afterFirst = commands.filter((c) =>
      c.includes("node_modules/camoufox-js"),
    ).length;
    expect(afterFirst).toBeGreaterThan(0);

    await backend.navigate("https://target.example/b");
    const afterSecond = commands.filter((c) =>
      c.includes("node_modules/camoufox-js"),
    ).length;
    expect(afterSecond).toBe(afterFirst);
  });

  it("fetches cookies from the sandbox context", async () => {
    const cookies = [
      {
        name: "session",
        value: "abc",
        domain: "target.example",
        path: "/",
        httpOnly: true,
        secure: true,
      },
    ];
    const { sandbox } = makeFakeSandbox({
      success: true,
      cookies,
      cookieHeader: "session=abc",
    });
    const backend = SandboxBrowserBackend(makeCtx(sandbox, rootPath));

    const result = await backend.getCookies();

    expect(result).toEqual({
      success: true,
      cookies,
      cookieHeader: "session=abc",
    });
  });
});

describe("installSandboxPlaywright Node runtime", () => {
  function sandboxWithNode(version: string): {
    sandbox: UnifiedSandbox;
    commands: string[];
  } {
    const commands: string[] = [];
    const sandbox: UnifiedSandbox = {
      type: "linux",
      execute: vi.fn(async (command: string) => {
        commands.push(command);
        if (command === "which apk")
          return { stdout: "", stderr: "", exitCode: 1, success: false };
        if (command.startsWith("node -p")) return ok(`${version}\n`);
        return ok();
      }),
    };
    return { sandbox, commands };
  }

  it("refuses a Node 20 sandbox before installing camoufox-js", async () => {
    const { sandbox, commands } = sandboxWithNode("20.18.1");
    await expect(installSandboxPlaywright(sandbox)).rejects.toThrow(
      "Camoufox requires Node 22 or newer in the sandbox image; found 20.18.1.",
    );
    expect(commands.some((c) => c.includes("npm install"))).toBe(false);
  });

  it("installs on a Node 22 sandbox", async () => {
    const { sandbox, commands } = sandboxWithNode("22.23.5");
    await installSandboxPlaywright(sandbox);
    expect(
      commands.some((c) =>
        c.includes("npm install --save-exact camoufox-js@0.13.0"),
      ),
    ).toBe(true);
  });
});
