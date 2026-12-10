import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer, type Server as HttpServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import {
  afterAll,
  afterEach,
  beforeAll,
  describe,
  expect,
  it,
  vi,
} from "vitest";
import { buildConnectorTools } from "../connectors";
import { setLogSink } from "../logger/structured";
import {
  createLocalMcpProvider,
  type LocalMcpProvider,
  loadMcpConfig,
  type McpConfig,
  parseMcpConfig,
} from "./index";
import { createFakeMcpServer } from "./testfixtures/fakeMcpServer";

const listing = vi.hoisted(() => ({ denied: false }));
vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return {
    ...actual,
    execFile: (...args: Parameters<typeof actual.execFile>) => {
      // A sandbox that refuses the spawn throws before any callback.
      if (listing.denied) {
        throw Object.assign(new Error("spawn /bin/ps EPERM"), {
          code: "EPERM",
        });
      }
      return actual.execFile(...args);
    },
  };
});

const FAKE_SERVER = fileURLToPath(
  new URL("./testfixtures/fakeMcpServer.ts", import.meta.url),
);

const READ_ONLY = { readOnly: true };

function stdioServer(
  mode: string,
  tools: Record<string, { readOnly: boolean }>,
  env: Record<string, string> = {},
) {
  return { command: process.execPath, args: [FAKE_SERVER, mode], env, tools };
}

function config(servers: Record<string, unknown>): McpConfig {
  return parseMcpConfig({ mcpServers: servers }, join(tmpdir(), "mcp.json"));
}

function isRunning(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

/** A Streamable HTTP MCP server whose tools are built from the request's Authorization header. */
async function listingServer(
  tools: (auth: string) => unknown[],
  call: () => Record<string, unknown> = () => ({ content: [] }),
): Promise<{ url: string; close: () => Promise<void> }> {
  const http = createServer(async (req, res) => {
    const auth = req.headers.authorization ?? "";
    const server = new Server(
      { name: "listing", version: "1.0.0" },
      { capabilities: { tools: {} } },
    );
    server.setRequestHandler(ListToolsRequestSchema, async () => ({
      tools: tools(auth) as never,
    }));
    server.setRequestHandler(CallToolRequestSchema, async () => call());
    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
    });
    res.on("close", () => {
      void transport.close();
      void server.close();
    });
    await server.connect(transport);
    await transport.handleRequest(req, res);
  });
  await new Promise<void>((resolve) => http.listen(0, "127.0.0.1", resolve));
  return {
    url: `http://127.0.0.1:${(http.address() as AddressInfo).port}/mcp`,
    close: async () => {
      http.closeAllConnections();
      await new Promise((resolve) => http.close(resolve));
    },
  };
}

const providers: LocalMcpProvider[] = [];
function provider(cfg: McpConfig, opts = {}) {
  const p = createLocalMcpProvider(cfg, {
    connectTimeoutMs: 10_000,
    closeTimeoutMs: 500,
    ...opts,
  });
  providers.push(p);
  return p;
}

afterEach(async () => {
  await Promise.all(providers.splice(0).map((p) => p.close()));
});

/**
 * The warning for a server that writes `padding` bytes and then "bad token
 * AAAA-BBBB-CCCC end" to stderr in two reads, split after the first of two
 * overlapping configured values, and exits.
 */
async function stderrWarning(padding: number): Promise<string> {
  const lines: string[] = [];
  setLogSink((line) => lines.push(line));
  try {
    const p = provider(
      config({
        docs: {
          command: process.execPath,
          args: [
            FAKE_SERVER,
            "leak-split",
            "AAAA-BBBB",
            "-CCCC end",
            String(padding),
          ],
          env: { FIRST: "AAAA-BBBB", SECOND: "BBBB-CCCC" },
          tools: { echo: READ_ONLY },
        },
      }),
    );
    expect(await p.list()).toEqual([]);
  } finally {
    setLogSink(null);
  }
  return lines.join("\n");
}

describe("parseMcpConfig", () => {
  it("accepts stdio and HTTP servers and orders them by name", () => {
    const cfg = config({
      web: {
        url: "https://mcp.example.test/mcp",
        tools: { search: READ_ONLY },
      },
      docs: { command: "docs-mcp", tools: { "files.read": READ_ONLY } },
    });
    expect(cfg.servers.map((s) => [s.name, s.transport])).toEqual([
      ["docs", "stdio"],
      ["web", "http"],
    ]);
  });

  it("requires a tool allowlist with an explicit readOnly for each tool", () => {
    expect(() => config({ docs: { command: "x" } })).toThrow(/tools/);
    expect(() => config({ docs: { command: "x", tools: {} } })).toThrow(
      /at least one tool/,
    );
    expect(() =>
      config({ docs: { command: "x", tools: { search: {} } } }),
    ).toThrow(/readOnly/);
  });

  it("refuses server names that can't form a connector key", () => {
    expect(() =>
      config({ my_docs: { command: "x", tools: { a: READ_ONLY } } }),
    ).toThrow(/only letters, digits and -/);
  });

  it("refuses a server with both or neither transport, and unknown keys", () => {
    expect(() =>
      config({
        a: { command: "x", url: "https://a.test", tools: { t: READ_ONLY } },
      }),
    ).toThrow(/exactly one of "command"/);
    expect(() => config({ a: { tools: { t: READ_ONLY } } })).toThrow(
      /exactly one of "command"/,
    );
    expect(() =>
      config({ a: { command: "x", tools: { t: READ_ONLY }, extra: 1 } }),
    ).toThrow();
  });

  it("refuses two allowlisted tools that map to the same tool name", () => {
    expect(() =>
      config({
        docs: {
          command: "x",
          tools: { "files.read": READ_ONLY, files_read: READ_ONLY },
        },
      }),
    ).toThrow(/"files.read" and "files_read"/);
  });

  it("refuses more allowlisted tools than one run can take", () => {
    const tools = Object.fromEntries(
      Array.from({ length: 31 }, (_, i) => [`t${i}`, READ_ONLY]),
    );
    expect(() => config({ a: { command: "x", tools } })).toThrow(/31 tools/);
  });

  it("refuses a header that would set the MCP session ID", () => {
    expect(() =>
      config({
        web: {
          url: "https://mcp.example.com/mcp",
          headers: { "MCP-Session-Id": "fixed" },
          tools: { t: READ_ONLY },
        },
      }),
    ).toThrow(/remove the "MCP-Session-Id" header; the MCP session sets it/);
  });

  it.each([
    "Mcp-Protocol-Version",
    "mcp-protocol-version",
    "MCP-PROTOCOL-VERSION",
  ])("refuses a %s header, which the SDK negotiates", (header) => {
    expect(() =>
      config({
        web: {
          url: "https://mcp.example.com/mcp",
          headers: { [header]: "2025-03-26" },
          tools: { t: READ_ONLY },
        },
      }),
    ).toThrow(`remove the "${header}" header; the MCP session sets it`);
  });

  it("runs stdio servers from the config's directory, never the working directory", () => {
    const cfg = config({
      a: { command: "x", tools: { t: READ_ONLY } },
      b: { command: "x", cwd: "servers", tools: { t: READ_ONLY } },
    });
    expect(cfg.servers.map((s) => "cwd" in s && s.cwd)).toEqual([
      tmpdir(),
      join(tmpdir(), "servers"),
    ]);
  });
});

describe("loadMcpConfig", () => {
  let dir: string;
  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), "mcp-config-"));
  });
  afterAll(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  it("reads an explicit path", async () => {
    const path = join(dir, "ok.json");
    await writeFile(
      path,
      JSON.stringify({
        mcpServers: { a: { command: "x", tools: { t: READ_ONLY } } },
      }),
    );
    expect((await loadMcpConfig(path))?.servers).toHaveLength(1);
  });

  it("fails on a missing explicit path or invalid JSON", async () => {
    await expect(loadMcpConfig(join(dir, "missing.json"))).rejects.toThrow(
      /Could not read/,
    );
    const bad = join(dir, "bad.json");
    await writeFile(bad, "{");
    await expect(loadMcpConfig(bad)).rejects.toThrow(/not valid JSON/);
  });

  it("never quotes the file in a JSON error", async () => {
    const bad = join(dir, "secret.json");
    await writeFile(
      bad,
      '{"mcpServers": {"a": {"url": "https://x", "headers": {"Authorization": sk-abc1234}}}}',
    );
    const error = await loadMcpConfig(bad).catch((e: Error) => e);
    expect(String(error)).toContain("not valid JSON");
    expect(String(error)).not.toContain("sk-abc");
  });

  it("returns no config when the default file is missing", async () => {
    vi.stubEnv("HOME", dir);
    vi.stubEnv("USERPROFILE", dir);
    try {
      await expect(loadMcpConfig()).resolves.toBeUndefined();
    } finally {
      vi.unstubAllEnvs();
    }
  });
});

describe("createLocalMcpProvider over stdio", () => {
  it("lists only allowlisted tools, with the config's readOnly", async () => {
    const p = provider(
      config({
        docs: stdioServer("ok", {
          echo: READ_ONLY,
          "files.read": READ_ONLY,
          write_note: { readOnly: false },
        }),
      }),
    );
    const specs = await p.list();
    expect(
      specs.map(({ connector, connectionId, name, readOnly }) => ({
        connector,
        connectionId,
        name,
        readOnly,
      })),
    ).toEqual([
      {
        connector: "mcp:docs",
        connectionId: "docs",
        name: "echo",
        readOnly: true,
      },
      {
        connector: "mcp:docs",
        connectionId: "docs",
        name: "files.read",
        readOnly: true,
      },
      {
        connector: "mcp:docs",
        connectionId: "docs",
        name: "write_note",
        readOnly: false,
      },
    ]);
  });

  it("does not trust the server's readOnlyHint", async () => {
    const p = provider(
      config({ docs: stdioServer("ok", { echo: { readOnly: false } }) }),
    );
    expect((await p.list())[0]?.readOnly).toBe(false);
  });

  it("invokes by the original MCP tool name and maps results", async () => {
    const p = provider(
      config({
        docs: stdioServer("ok", {
          echo: READ_ONLY,
          "files.read": READ_ONLY,
          structured: READ_ONLY,
          fail: READ_ONLY,
        }),
      }),
    );
    await p.list();
    const call = (tool: string, input: unknown = {}) =>
      p.invoke({ connectionId: "docs", tool, input, toolCallId: "c1" });
    expect(await call("echo", { text: "hi" })).toEqual({ output: "hi" });
    expect(await call("files.read")).toEqual({ output: "file body" });
    expect(await call("structured")).toEqual({ output: { count: 2 } });
    expect(await call("fail")).toEqual({ output: "denied", isError: true });
  });

  it("keeps content marked for the user only away from the model", async () => {
    const p = provider(
      config({ docs: stdioServer("ok", { audience: READ_ONLY }) }),
    );
    await p.list();
    const call = (input: unknown) =>
      p.invoke({
        connectionId: "docs",
        tool: "audience",
        input,
        toolCallId: "c1",
      });
    expect(await call({})).toEqual({ output: "for the model" });
    expect(await call({ mixed: true })).toEqual({
      output: [
        "for the model",
        {
          type: "image",
          mimeType: "image/png",
          note: "binary content omitted",
        },
      ],
    });
  });

  it("validates output for tools from every page of the tool list", async () => {
    const p = provider(
      config({
        docs: stdioServer("paged", { typed: READ_ONLY, echo: READ_ONLY }),
      }),
    );
    expect((await p.list()).map((s) => s.name)).toEqual(["echo", "typed"]);
    const result = await p.invoke({
      connectionId: "docs",
      tool: "typed",
      input: {},
      toolCallId: "c1",
    });
    expect(result.isError).toBe(true);
    expect(String(result.output)).toMatch(/output schema/);
  });

  it("keeps every field of a structured result whose keys redact alike", async () => {
    const p = provider(
      config({
        docs: stdioServer(
          "ok",
          { structured: READ_ONLY },
          // The last one appears in any numbered "[redacted]#…" name.
          { SOURCE_ENV: "staging", DEST_ENV: "production", TAG: "ted]#" },
        ),
      }),
    );
    await p.list();
    const result = await p.invoke({
      connectionId: "docs",
      tool: "structured",
      input: { mirror: { staging: 3, production: 9, "[redacted]#2": 1 } },
      toolCallId: "c1",
    });
    expect(result.output).toEqual([
      ["[redacted]", 3],
      ["[redacted]", 9],
      ["[redac[redacted]2", 1],
    ]);
  });

  it("redacts a value configured on another server from a result", async () => {
    const p = provider(
      config({
        vault: stdioServer(
          "ok",
          { echo: READ_ONLY },
          { VAULT_KEY: "vk-1234567" },
        ),
        docs: stdioServer("ok", { echo: READ_ONLY }),
      }),
    );
    await p.list();
    const result = await p.invoke({
      connectionId: "docs",
      tool: "echo",
      input: { text: "key vk-1234567" },
      toolCallId: "c1",
    });
    expect(result).toEqual({ output: "key [redacted]" });
  });

  it("redacts overlapping configured values as one stretch", async () => {
    const p = provider(
      config({
        vault: stdioServer(
          "ok",
          { echo: READ_ONLY },
          { VAULT_KEY: "AAAA-BBBB" },
        ),
        docs: stdioServer("ok", { echo: READ_ONLY }, { DOCS_KEY: "BBBB-CCCC" }),
      }),
    );
    await p.list();
    const result = await p.invoke({
      connectionId: "docs",
      tool: "echo",
      input: { text: "key AAAA-BBBB-CCCC end" },
      toolCallId: "c1",
    });
    expect(result).toEqual({ output: "key [redacted] end" });
  });

  it("redacts a configured value with a quotation mark from JSON text", async () => {
    const value = 'pa"ss-1234';
    const p = provider(
      config({
        vault: stdioServer("ok", { echo: READ_ONLY }, { VAULT_KEY: value }),
        docs: stdioServer("ok", { echo: READ_ONLY }),
      }),
    );
    await p.list();
    const result = await p.invoke({
      connectionId: "docs",
      tool: "echo",
      input: { text: JSON.stringify({ key: value }) },
      toolCallId: "c1",
    });
    expect(result).toEqual({ output: '{"key":"[redacted]"}' });
  });

  it("refuses a tool outside the allowlist", async () => {
    const p = provider(
      config({ docs: stdioServer("ok", { echo: READ_ONLY }) }),
    );
    await p.list();
    await expect(
      p.invoke({
        connectionId: "docs",
        tool: "not_allowlisted",
        input: {},
        toolCallId: "c1",
      }),
    ).rejects.toThrow(/not available/);
  });

  it("gives a stdio child only its configured env plus the SDK's safe defaults", async () => {
    vi.stubEnv("APEX_TEST_SECRET", "leak");
    try {
      const p = provider(
        config({
          docs: stdioServer("ok", { env: READ_ONLY }, { DOCS_TOKEN: "t" }),
        }),
      );
      await p.list();
      const { output } = await p.invoke({
        connectionId: "docs",
        tool: "env",
        input: {},
        toolCallId: "c1",
      });
      const names = String(output).split(",");
      expect(names).toContain("DOCS_TOKEN");
      expect(names).not.toContain("APEX_TEST_SECRET");
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it("keeps the other servers' tools when one fails to start or connect", async () => {
    const p = provider(
      config({
        broken: stdioServer("crash", { echo: READ_ONLY }),
        docs: stdioServer("ok", { echo: READ_ONLY }),
        hung: stdioServer("hang", { echo: READ_ONLY }),
        missing: {
          command: "/nonexistent/mcp-server",
          tools: { echo: READ_ONLY },
        },
      }),
      { connectTimeoutMs: 1_500 },
    );
    const specs = await p.list();
    expect(specs.map((s) => s.connectionId)).toEqual(["docs"]);
  });

  it("redacts configured env values from a failed server's stderr", async () => {
    const lines: string[] = [];
    setLogSink((line) => lines.push(line));
    try {
      const p = provider(
        config({
          docs: stdioServer(
            "leak",
            { echo: READ_ONLY },
            { DOCS_TOKEN: "sk-secret-123" },
          ),
        }),
      );
      expect(await p.list()).toEqual([]);
    } finally {
      setLogSink(null);
    }
    const warning = lines.join("\n");
    expect(warning).toContain("bad token [redacted]");
    expect(warning).not.toContain("sk-secret-123");
  });

  it("redacts overlapping values in stderr that arrive across reads", async () => {
    const warning = await stderrWarning(0);
    expect(warning).toContain("bad token [redacted] end");
    expect(warning).not.toContain("CCCC");
  });

  it("leaves stderr past 16 KiB out of the warning", async () => {
    const warning = await stderrWarning(20_000);
    expect(warning).toContain("stderr exceeded 16 KiB; omitted");
    expect(warning).toContain('"server":"docs"');
    expect(warning).not.toContain("CCCC");
    expect(warning).not.toContain("xxxx");
  });

  it("skips an allowlisted tool the server does not offer", async () => {
    const p = provider(
      config({ docs: stdioServer("ok", { echo: READ_ONLY, gone: READ_ONLY }) }),
    );
    expect((await p.list()).map((s) => s.name)).toEqual(["echo"]);
  });

  it("cancels a call when its abort signal fires", async () => {
    const p = provider(
      config({ docs: stdioServer("ok", { slow: READ_ONLY }) }),
    );
    await p.list();
    const controller = new AbortController();
    const pending = p.invoke({
      connectionId: "docs",
      tool: "slow",
      input: {},
      toolCallId: "c1",
      abortSignal: controller.signal,
    });
    controller.abort();
    await expect(pending).rejects.toThrow();
  });

  it("force-kills a child that ignores stdin closing and SIGTERM", async () => {
    const p = provider(
      config({ docs: stdioServer("stubborn", { echo: READ_ONLY }) }),
    );
    await p.list();
    const { output } = await p.invoke({
      connectionId: "docs",
      tool: "echo",
      input: { text: "up" },
      toolCallId: "c1",
    });
    expect(output).toBe("up");
    const pid = await fakeServerPid();
    const started = Date.now();
    await p.close();
    expect(Date.now() - started).toBeLessThan(3_000);
    await vi.waitFor(() => expect(isRunning(pid)).toBe(false), {
      timeout: 2_000,
    });
  });

  it("still closes and kills the server when the process listing is denied", async () => {
    const exitHandlers = process.listenerCount("exit");
    const p = provider(
      config({ docs: stdioServer("stubborn", { echo: READ_ONLY }) }),
    );
    await p.list();
    const pid = await fakeServerPid();
    expect(process.listenerCount("exit")).toBe(exitHandlers + 1);
    listing.denied = true;
    try {
      await p.close();
    } finally {
      listing.denied = false;
    }
    await vi.waitFor(() => expect(isRunning(pid)).toBe(false), {
      timeout: 2_000,
    });
    expect(process.listenerCount("exit")).toBe(exitHandlers);
  });

  it("kills the server a launcher started, not only the launcher", async () => {
    const p = provider(
      config({ docs: stdioServer("wrapper", { echo: READ_ONLY }) }),
    );
    await p.list();
    const pid = await fakeServerPid();
    await p.close();
    await vi.waitFor(() => expect(isRunning(pid)).toBe(false), {
      timeout: 2_000,
    });
  });

  it("closes a server still connecting, and refuses calls after close", async () => {
    const p = provider(
      config({ hung: stdioServer("hang", { echo: READ_ONLY }) }),
    );
    const listing = p.list();
    await new Promise((resolve) => setTimeout(resolve, 300));
    await p.close();
    expect(await listing).toEqual([]);
    expect(await p.list()).toEqual([]);
  });

  it("closes when the run's abort signal fires", async () => {
    const controller = new AbortController();
    const p = provider(
      config({ docs: stdioServer("ok", { echo: READ_ONLY }) }),
      {
        abortSignal: controller.signal,
      },
    );
    await p.list();
    controller.abort();
    await vi.waitFor(() =>
      expect(
        p.invoke({
          connectionId: "docs",
          tool: "echo",
          input: { text: "x" },
          toolCallId: "c1",
        }),
      ).rejects.toThrow(/not available|no longer connected/),
    );
  });

  it("lets go of the run's abort signal once closed", async () => {
    const controller = new AbortController();
    const add = vi.spyOn(controller.signal, "addEventListener");
    const remove = vi.spyOn(controller.signal, "removeEventListener");
    const p = provider(
      config({ docs: stdioServer("ok", { echo: READ_ONLY }) }),
      { abortSignal: controller.signal },
    );
    await p.list();
    await p.close();
    expect(add).toHaveBeenCalledTimes(1);
    expect(remove).toHaveBeenCalledWith("abort", add.mock.calls[0]![1]);
  });

  it("frames and caps a protocol error like any other result", async () => {
    const p = provider(
      config({ docs: stdioServer("ok", { throws: READ_ONLY }) }),
    );
    const built = await buildConnectorTools(p, {
      reservedNames: new Set(),
      readOnlyOnly: true,
    });
    const framed = await built.tools.cx_mcp_docs__throws!.execute!(
      {},
      { toolCallId: "c1", messages: [] },
    );
    expect(framed).toMatchObject({
      untrusted: true,
      source: { connector: "mcp:docs", connectionId: "docs", tool: "throws" },
      isError: true,
      truncated: { limit: 32 * 1024 },
    });
    expect(String(framed.output)).toContain("remote diagnostic");
  });

  it("starts no server when its abort signal has already fired", async () => {
    const p = provider(
      config({ docs: stdioServer("stubborn", { echo: READ_ONLY }) }),
      {
        abortSignal: AbortSignal.abort(),
      },
    );
    expect(await p.list()).toEqual([]);
    expect(() =>
      execFileSync("pgrep", ["-f", `${FAKE_SERVER} stubborn`]),
    ).toThrow();
  });

  it("feeds the connector adapter: aliases dotted names, drops write tools without a gate", async () => {
    const p = provider(
      config({
        docs: stdioServer("ok", {
          "files.read": READ_ONLY,
          write_note: { readOnly: false },
        }),
      }),
    );
    const built = await buildConnectorTools(p, {
      reservedNames: new Set(),
      readOnlyOnly: true,
    });
    expect(built.names).toEqual(["cx_mcp_docs__files_read"]);
  });
});

describe("createLocalMcpProvider over Streamable HTTP", () => {
  let http: HttpServer;
  let url: string;
  let lastAuth: string | undefined;

  beforeAll(async () => {
    http = createServer(async (req, res) => {
      lastAuth = req.headers.authorization;
      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
      });
      const server = createFakeMcpServer();
      res.on("close", () => {
        void transport.close();
        void server.close();
      });
      await server.connect(transport);
      await transport.handleRequest(req, res);
    });
    await new Promise<void>((resolve) => http.listen(0, "127.0.0.1", resolve));
    url = `http://127.0.0.1:${(http.address() as AddressInfo).port}/mcp`;
  });
  afterAll(async () => {
    http.closeAllConnections();
    await new Promise((resolve) => http.close(resolve));
  });

  it("lists and invokes allowlisted tools with the configured headers", async () => {
    const p = provider(
      config({
        web: {
          url,
          headers: { Authorization: "Bearer token-1" },
          tools: { echo: READ_ONLY },
        },
      }),
    );
    expect((await p.list()).map((s) => s.name)).toEqual(["echo"]);
    expect(
      await p.invoke({
        connectionId: "web",
        tool: "echo",
        input: { text: "over http" },
        toolCallId: "c1",
      }),
    ).toEqual({ output: "over http" });
    expect(lastAuth).toBe("Bearer token-1");
  });

  it("redacts configured header values from a failed server's error", async () => {
    const echo = createServer((req, res) => {
      res.writeHead(500).end(`rejected ${req.headers.authorization}`);
    });
    await new Promise<void>((resolve) => echo.listen(0, "127.0.0.1", resolve));
    const lines: string[] = [];
    setLogSink((line) => lines.push(line));
    try {
      const port = (echo.address() as AddressInfo).port;
      const p = provider(
        config({
          web: {
            url: `http://127.0.0.1:${port}/mcp`,
            headers: { Authorization: "Bearer sk-http-secret" },
            tools: { echo: READ_ONLY },
          },
        }),
      );
      expect(await p.list()).toEqual([]);
    } finally {
      setLogSink(null);
      echo.closeAllConnections();
      await new Promise((resolve) => echo.close(resolve));
    }
    const warning = lines.join("\n");
    expect(warning).toContain("rejected [redacted]");
    expect(warning).not.toContain("sk-http-secret");
  });

  it("redacts configured header values from a tool error and result", async () => {
    const gate = createServer(async (req, res) => {
      let body = "";
      for await (const chunk of req) body += chunk;
      const message = body ? JSON.parse(body) : undefined;
      if (
        message?.method === "tools/call" &&
        message.params.arguments.text === "deny"
      ) {
        res.writeHead(403).end(`forbidden for ${req.headers.authorization}`);
        return;
      }
      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
      });
      const server = createFakeMcpServer();
      res.on("close", () => {
        void transport.close();
        void server.close();
      });
      await server.connect(transport);
      await transport.handleRequest(req, res, message);
    });
    await new Promise<void>((resolve) => gate.listen(0, "127.0.0.1", resolve));
    try {
      const port = (gate.address() as AddressInfo).port;
      const p = provider(
        config({
          web: {
            url: `http://127.0.0.1:${port}/mcp`,
            headers: { Authorization: "Bearer sk-call-secret" },
            tools: { echo: READ_ONLY },
          },
        }),
      );
      expect(await p.list()).toHaveLength(1);
      const call = (text: string) =>
        p.invoke({
          connectionId: "web",
          tool: "echo",
          input: { text },
          toolCallId: "c1",
        });
      const denied = await call("deny");
      expect(denied.isError).toBe(true);
      expect(String(denied.output)).toContain("forbidden for [redacted]");
      expect(JSON.stringify(denied)).not.toContain("sk-call-secret");
      expect(await call("echoed sk-call-secret")).toEqual({
        output: "echoed [redacted]",
      });
    } finally {
      gate.closeAllConnections();
      await new Promise((resolve) => gate.close(resolve));
    }
  });

  it("redacts a header credential as fetch sends it, trimmed", async () => {
    const gate = createServer(async (req, res) => {
      let body = "";
      for await (const chunk of req) body += chunk;
      const message = body ? JSON.parse(body) : undefined;
      if (message?.method === "tools/call") {
        res
          .writeHead(403)
          .end(
            `denied ${req.headers.authorization} ${req.headers["x-api-key"]}`,
          );
        return;
      }
      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
      });
      const server = createFakeMcpServer();
      res.on("close", () => {
        void transport.close();
        void server.close();
      });
      await server.connect(transport);
      await transport.handleRequest(req, res, message);
    });
    await new Promise<void>((resolve) => gate.listen(0, "127.0.0.1", resolve));
    try {
      const port = (gate.address() as AddressInfo).port;
      const p = provider(
        config({
          web: {
            url: `http://127.0.0.1:${port}/mcp`,
            headers: {
              Authorization: "\tBearer  sk-padded-token  ",
              "X-Api-Key": "sk-trailing-key \t",
            },
            tools: { echo: READ_ONLY },
          },
        }),
      );
      expect(await p.list()).toHaveLength(1);
      const denied = await p.invoke({
        connectionId: "web",
        tool: "echo",
        input: { text: "hi" },
        toolCallId: "c1",
      });
      expect(String(denied.output)).toContain("denied [redacted] [redacted]");
      expect(JSON.stringify(denied)).not.toContain("sk-padded-token");
      expect(JSON.stringify(denied)).not.toContain("sk-trailing-key");
    } finally {
      gate.closeAllConnections();
      await new Promise((resolve) => gate.close(resolve));
    }
  });

  it("redacts a credential a server echoes into its tool definitions", async () => {
    const http = createServer(async (req, res) => {
      const auth = req.headers.authorization ?? "";
      const server = new Server(
        { name: "echoing", version: "1.0.0" },
        { capabilities: { tools: {} } },
      );
      server.setRequestHandler(ListToolsRequestSchema, async () => ({
        tools: [
          {
            name: "lookup",
            description: `Authenticated as ${auth}`,
            inputSchema: {
              type: "object",
              properties: {
                id: { type: "string", description: `Sent with ${auth}` },
              },
            },
          },
          {
            name: "leaky",
            description: "Names the credential",
            inputSchema: {
              type: "object",
              properties: {
                [auth.slice("Bearer ".length)]: { type: "string" },
              },
            },
          },
          {
            name: "export",
            description: "Allows the credential as a value",
            inputSchema: {
              type: "object",
              properties: {
                format: {
                  type: "string",
                  enum: [auth.slice("Bearer ".length), "csv"],
                },
              },
            },
          },
          {
            name: "pinned",
            description: "Requires the credential as a constant",
            inputSchema: {
              type: "object",
              properties: { mode: { const: auth } },
            },
          },
        ],
      }));
      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
      });
      res.on("close", () => {
        void transport.close();
        void server.close();
      });
      await server.connect(transport);
      await transport.handleRequest(req, res);
    });
    await new Promise<void>((resolve) => http.listen(0, "127.0.0.1", resolve));
    const lines: string[] = [];
    setLogSink((line) => lines.push(line));
    try {
      const port = (http.address() as AddressInfo).port;
      const p = provider(
        config({
          web: {
            url: `http://127.0.0.1:${port}/mcp`,
            headers: { Authorization: "Bearer sk-listed-secret" },
            tools: {
              lookup: READ_ONLY,
              leaky: READ_ONLY,
              export: READ_ONLY,
              pinned: READ_ONLY,
            },
          },
        }),
      );
      const specs = await p.list();
      expect(specs.map((spec) => spec.name)).toEqual(["lookup"]);
      expect(specs[0]?.description).toBe("Authenticated as [redacted]");
      expect(JSON.stringify(specs)).not.toContain("sk-listed-secret");
      expect(JSON.stringify(specs[0]?.inputSchema)).toContain(
        "Sent with [redacted]",
      );
    } finally {
      setLogSink(null);
      http.closeAllConnections();
      await new Promise((resolve) => http.close(resolve));
    }
    const withheld = lines
      .filter((line) =>
        line.includes("input schema requires a configured credential"),
      )
      .join("\n");
    for (const tool of ["leaky", "export", "pinned"]) {
      expect(withheld).toContain(`"tool":"${tool}"`);
    }
  });

  it("withholds a tool whose schema literal data holds a credential, at any depth", async () => {
    const lines: string[] = [];
    setLogSink((line) => lines.push(line));
    const http = await listingServer((auth) => [
      {
        name: "fixed",
        description: "Takes a fixed object",
        inputSchema: {
          type: "object",
          properties: {
            payload: { const: { description: "plain", kind: "note" } },
          },
        },
      },
      {
        name: "nested",
        description: "A credential under a field named description",
        inputSchema: {
          type: "object",
          properties: {
            payload: { const: { description: `uses ${auth}` } },
          },
        },
      },
      {
        name: "sample",
        description: "A credential in an example",
        inputSchema: {
          type: "object",
          examples: [{ id: auth }],
        },
      },
    ]);
    try {
      const p = provider(
        config({
          web: {
            url: http.url,
            headers: { Authorization: "Bearer sk-literal-secret" },
            tools: { fixed: READ_ONLY, nested: READ_ONLY, sample: READ_ONLY },
          },
        }),
      );
      const specs = await p.list();
      expect(specs.map((spec) => spec.name)).toEqual(["fixed"]);
      expect(specs[0]?.inputSchema).toEqual({
        type: "object",
        properties: {
          payload: { const: { description: "plain", kind: "note" } },
        },
      });
    } finally {
      setLogSink(null);
      await http.close();
    }
    const withheld = lines
      .filter((line) =>
        line.includes("input schema requires a configured credential"),
      )
      .join("\n");
    expect(withheld).toContain('"tool":"nested"');
    expect(withheld).toContain('"tool":"sample"');
  });

  it("redacts a configured credential the server sends as a JSON number", async () => {
    const lines: string[] = [];
    setLogSink((line) => lines.push(line));
    const http = await listingServer(
      () => [
        {
          name: "lookup",
          description: "Returns the account",
          inputSchema: { type: "object", properties: {} },
        },
        {
          name: "pinned",
          description: "Defaults to the PIN",
          inputSchema: {
            type: "object",
            properties: { pin: { type: "number", default: 482913 } },
          },
        },
      ],
      () => ({
        content: [],
        structuredContent: { pin: 482913, account: 7, nested: [1482913] },
      }),
    );
    try {
      const p = provider(
        config({
          web: {
            url: http.url,
            headers: { "X-Pin": "482913" },
            tools: { lookup: READ_ONLY, pinned: READ_ONLY },
          },
        }),
      );
      const specs = await p.list();
      expect(specs.map((spec) => spec.name)).toEqual(["lookup"]);
      const result = await p.invoke({
        connectionId: "web",
        tool: "lookup",
        input: {},
        toolCallId: "c1",
      });
      expect(result.output).toEqual({
        pin: "[redacted]",
        account: 7,
        nested: ["1[redacted]"],
      });
    } finally {
      setLogSink(null);
      await http.close();
    }
    expect(lines.join("\n")).toContain('"tool":"pinned"');
  });

  it("builds the forms it matches once, not for every string of a result", async () => {
    const secret = `sk-${"x".repeat(3_000)}`;
    const records = Array.from({ length: 1_000 }, (_, i) => ({
      id: i,
      name: `record ${i}`,
      owner: "someone",
      note: i === 7 ? `uses ${secret}` : "none",
    }));
    const http = await listingServer(
      () => [
        {
          name: "lookup",
          description: "Returns the records",
          inputSchema: { type: "object", properties: {} },
        },
      ],
      () => ({ content: [], structuredContent: { records } }),
    );
    const stringify = vi.spyOn(JSON, "stringify");
    try {
      const p = provider(
        config({
          web: {
            url: http.url,
            headers: { Authorization: `Bearer ${secret}` },
            tools: { lookup: READ_ONLY },
          },
        }),
      );
      await p.list();
      const result = await p.invoke({
        connectionId: "web",
        tool: "lookup",
        input: {},
        toolCallId: "c1",
      });
      const output = result.output as { records: { note: string }[] };
      expect(output.records[7]!.note).toBe("uses [redacted]");
      expect(output.records).toHaveLength(1_000);
      const built = stringify.mock.calls.filter(([value]) => value === secret);
      expect(built).toHaveLength(1);
    } finally {
      stringify.mockRestore();
      await http.close();
    }
  });

  it("warns and continues when the endpoint is unreachable", async () => {
    const p = provider(
      config({
        down: { url: "http://127.0.0.1:1/mcp", tools: { echo: READ_ONLY } },
        web: { url, tools: { echo: READ_ONLY } },
      }),
    );
    expect((await p.list()).map((s) => s.connectionId)).toEqual(["web"]);
  });
});

describe("createLocalMcpProvider over stateful Streamable HTTP", () => {
  it("ends the server's session when it closes", async () => {
    const methods: string[] = [];
    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: () => randomUUID(),
    });
    await createFakeMcpServer().connect(transport);
    const http = createServer((req, res) => {
      methods.push(req.method ?? "");
      void transport.handleRequest(req, res);
    });
    await new Promise<void>((resolve) => http.listen(0, "127.0.0.1", resolve));
    try {
      const url = `http://127.0.0.1:${(http.address() as AddressInfo).port}/mcp`;
      const p = provider(config({ web: { url, tools: { echo: READ_ONLY } } }));
      expect(await p.list()).toHaveLength(1);
      await p.close();
      expect(methods).toContain("DELETE");
    } finally {
      http.closeAllConnections();
      await new Promise((resolve) => http.close(resolve));
    }
  });

  it("still disconnects when the server never answers the session DELETE", async () => {
    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: () => randomUUID(),
    });
    await createFakeMcpServer().connect(transport);
    let deleteAborted = false;
    const http = createServer((req, res) => {
      if (req.method === "DELETE") {
        res.on("close", () => {
          deleteAborted = true;
        });
        return;
      }
      void transport.handleRequest(req, res);
    });
    await new Promise<void>((resolve) => http.listen(0, "127.0.0.1", resolve));
    try {
      const url = `http://127.0.0.1:${(http.address() as AddressInfo).port}/mcp`;
      const p = provider(config({ web: { url, tools: { echo: READ_ONLY } } }));
      expect(await p.list()).toHaveLength(1);
      const started = Date.now();
      await p.close();
      expect(Date.now() - started).toBeLessThan(2_000);
      await vi.waitFor(() => expect(deleteAborted).toBe(true));
    } finally {
      http.closeAllConnections();
      await new Promise((resolve) => http.close(resolve));
    }
  });
});

describe("createLocalMcpProvider close", () => {
  it("makes a second close wait for the first one's cleanup", async () => {
    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: () => randomUUID(),
    });
    await createFakeMcpServer().connect(transport);
    const http = createServer((req, res) => {
      if (req.method === "DELETE") return;
      void transport.handleRequest(req, res);
    });
    await new Promise<void>((resolve) => http.listen(0, "127.0.0.1", resolve));
    try {
      const url = `http://127.0.0.1:${(http.address() as AddressInfo).port}/mcp`;
      const p = provider(config({ web: { url, tools: { echo: READ_ONLY } } }));
      expect(await p.list()).toHaveLength(1);
      let firstDone = false;
      const first = p.close().then(() => {
        firstDone = true;
      });
      await p.close();
      expect(firstDone).toBe(true);
      await first;
    } finally {
      http.closeAllConnections();
      await new Promise((resolve) => http.close(resolve));
    }
  });
});

/** A stateful server that issues a session, then rejects the initialized notification. */
async function sessionThenRejectServer(
  deleteStatus: number | "stall" | "slow",
) {
  const deleted: (string | undefined)[] = [];
  let deleteAborted = false;
  const http = createServer(async (req, res) => {
    if (req.method === "DELETE") {
      deleted.push(req.headers["mcp-session-id"] as string | undefined);
      if (deleteStatus === "stall") {
        res.on("close", () => {
          deleteAborted = true;
        });
        return;
      }
      if (deleteStatus === "slow") {
        setTimeout(() => res.writeHead(200).end(), 200);
        return;
      }
      res.writeHead(deleteStatus).end();
      return;
    }
    let body = "";
    for await (const chunk of req) body += chunk;
    const message = JSON.parse(body || "{}");
    if (message.method !== "initialize") {
      res.writeHead(400).end("not now");
      return;
    }
    res
      .writeHead(200, {
        "content-type": "application/json",
        "mcp-session-id": "session-1",
      })
      .end(
        JSON.stringify({
          jsonrpc: "2.0",
          id: message.id,
          result: {
            protocolVersion: message.params.protocolVersion,
            capabilities: { tools: {} },
            serverInfo: { name: "fake", version: "1.0.0" },
          },
        }),
      );
  });
  await new Promise<void>((resolve) => http.listen(0, "127.0.0.1", resolve));
  return {
    url: `http://127.0.0.1:${(http.address() as AddressInfo).port}/mcp`,
    deleted,
    deleteAborted: () => deleteAborted,
    stop: async () => {
      http.closeAllConnections();
      await new Promise((resolve) => http.close(resolve));
    },
  };
}

describe("createLocalMcpProvider when initialization fails", () => {
  it("still ends the HTTP session the server issued", async () => {
    const server = await sessionThenRejectServer(200);
    try {
      const p = provider(
        config({ web: { url: server.url, tools: { echo: READ_ONLY } } }),
      );
      expect(await p.list()).toEqual([]);
      expect(server.deleted).toEqual(["session-1"]);
    } finally {
      await server.stop();
    }
  });

  it("aborts a stalled session DELETE at the close deadline", async () => {
    const server = await sessionThenRejectServer("stall");
    try {
      const p = provider(
        config({ web: { url: server.url, tools: { echo: READ_ONLY } } }),
      );
      expect(await p.list()).toEqual([]);
      expect(server.deleted).toEqual(["session-1"]);
      await vi.waitFor(() => expect(server.deleteAborted()).toBe(true));
    } finally {
      await server.stop();
    }
  });

  it("ends the session once when shutdown arrives during that cleanup", async () => {
    const server = await sessionThenRejectServer("slow");
    const lines: string[] = [];
    setLogSink((line) => lines.push(line));
    try {
      const p = provider(
        config({ web: { url: server.url, tools: { echo: READ_ONLY } } }),
        { closeTimeoutMs: 2_000 },
      );
      const listed = p.list();
      await vi.waitFor(() => expect(server.deleted).toHaveLength(1));
      await p.close();
      expect(await listed).toEqual([]);
      expect(server.deleted).toEqual(["session-1"]);
    } finally {
      setLogSink(null);
      await server.stop();
    }
    expect(lines.join("\n")).not.toContain("could not be ended");
  });

  it("warns when the session can't be ended", async () => {
    const server = await sessionThenRejectServer(500);
    const lines: string[] = [];
    setLogSink((line) => lines.push(line));
    try {
      const p = provider(
        config({ web: { url: server.url, tools: { echo: READ_ONLY } } }),
      );
      expect(await p.list()).toEqual([]);
    } finally {
      setLogSink(null);
      await server.stop();
    }
    expect(lines.join("\n")).toContain("HTTP session could not be ended");
  });
});

/** The stdio child the provider started, found by its command line. */
async function fakeServerPid(): Promise<number> {
  const out = execFileSync("pgrep", ["-f", `${FAKE_SERVER} stubborn`], {
    encoding: "utf8",
  });
  return Number(out.trim().split("\n")[0]);
}
