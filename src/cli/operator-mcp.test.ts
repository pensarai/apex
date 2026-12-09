import { type ChildProcess, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { afterEach, describe, expect, it } from "vitest";
import { createFakeMcpServer } from "../core/mcpConnectors/testfixtures/fakeMcpServer";

const rootCli = join(import.meta.dirname, "../cli.ts");
const agent = join(import.meta.dirname, "../core/api/offesecAgent.ts");
const herdr = join(import.meta.dirname, "../core/integrations/herdr.ts");
const fakeServer = join(
  import.meta.dirname,
  "../core/mcpConnectors/testfixtures/fakeMcpServer.ts",
);
const cleanups: Array<() => Promise<unknown>> = [];

afterEach(async () => {
  await Promise.all(cleanups.splice(0).map((cleanup) => cleanup()));
});

/** Starts `pensar -p` with an agent that lists the MCP tools, prints MCP_READY, then waits or returns. */
async function startOperator(
  mcpServers: Record<string, unknown>,
  agentWaits: boolean,
  options: { herdrPane?: boolean } = {},
): Promise<Operator> {
  const started = await spawnOperator(
    mcpServers,
    agentWaits,
    (config) => ["--mcp-config", config],
    options,
  );
  await waitFor(
    () => started.output().includes("MCP_READY"),
    () => started.output(),
  );
  return started;
}

interface Operator {
  child: ChildProcess;
  output: () => string;
  root: string;
  config: string;
}

/** Spawns `pensar -p hello` plus `extraArgs(configPath)` with a fixture home. */
async function spawnOperator(
  mcpServers: Record<string, unknown>,
  agentWaits: boolean,
  extraArgs: (config: string) => string[],
  { herdrPane = false } = {},
): Promise<Operator> {
  const root = await mkdtemp(join(tmpdir(), "apex-operator-mcp-"));
  cleanups.push(() => rm(root, { recursive: true, force: true }));
  const config = join(root, "mcp.json");
  await writeFile(config, JSON.stringify({ mcpServers }));
  const preload = join(root, "preload.ts");
  await writeFile(
    preload,
    `import os from "node:os";
import { mock } from "bun:test";
const fixtureOs = { ...os, homedir: () => ${JSON.stringify(root)} };
for (const name of ["os", "node:os"]) {
  mock.module(name, () => ({ ...fixtureOs, default: fixtureOs }));
}
${
  herdrPane
    ? `process.stdin.isTTY = true;
process.stdout.isTTY = true;
process.stdin.setRawMode = () => process.stdin;
mock.module(${JSON.stringify(herdr)}, () => ({
  createHerdrReporter: () => ({
    report: (report) => console.log("HERDR " + JSON.stringify(report)),
    release: async () => {},
  }),
}));`
    : `mock.module(${JSON.stringify(herdr)}, () => ({ createHerdrReporter: () => null }));`
}
mock.module(${JSON.stringify(agent)}, () => ({
  runOffensiveSecurityAgent: async ({ connectorTools }) => {
    await connectorTools.list();
    console.log("MCP_READY");
    ${agentWaits ? "await new Promise(() => {});" : ""}
  },
}));
`,
  );
  const child = spawn(
    "bun",
    [
      "--no-env-file",
      "--preload",
      preload,
      rootCli,
      "-p",
      "hello",
      ...extraArgs(config),
    ],
    {
      cwd: root,
      env: {
        PATH: process.env.PATH,
        OTEL_SDK_DISABLED: "true",
        ANTHROPIC_API_KEY: "test",
      },
      stdio: ["pipe", "pipe", "pipe"],
    },
  );
  let output = "";
  child.stdout?.on("data", (chunk) => {
    output += chunk;
  });
  child.stderr?.on("data", (chunk) => {
    output += chunk;
  });
  cleanups.push(async () => {
    if (child.exitCode === null) child.kill("SIGKILL");
  });
  return { child, output: () => output, root, config };
}

/** The exit code, or "still running" after 15 s. */
function exited(child: ChildProcess): Promise<number | null | string> {
  if (child.exitCode !== null) return Promise.resolve(child.exitCode);
  return Promise.race([
    new Promise<number | null>((resolve) => child.once("exit", resolve)),
    new Promise<string>((resolve) =>
      setTimeout(() => resolve("still running"), 15_000),
    ),
  ]);
}

async function waitFor(done: () => boolean, describe: () => string) {
  const deadline = Date.now() + 30_000;
  while (!done()) {
    if (Date.now() > deadline) throw new Error(`timed out:\n${describe()}`);
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
}

async function statefulHttpServer(): Promise<{
  url: string;
  methods: string[];
}> {
  const methods: string[] = [];
  const transport = new StreamableHTTPServerTransport({
    sessionIdGenerator: () => randomUUID(),
  });
  await createFakeMcpServer().connect(transport);
  const http: Server = createServer((req, res) => {
    methods.push(req.method ?? "");
    void transport.handleRequest(req, res);
  });
  await new Promise<void>((resolve) => http.listen(0, "127.0.0.1", resolve));
  cleanups.push(async () => {
    http.closeAllConnections();
    await new Promise((resolve) => http.close(resolve));
  });
  const { port } = http.address() as AddressInfo;
  return { url: `http://127.0.0.1:${port}/mcp`, methods };
}

describe("pensar -p with MCP servers", () => {
  it("ends the HTTP session when interrupted", async () => {
    const web = await statefulHttpServer();
    const { child, output } = await startOperator(
      { web: { url: web.url, tools: { echo: { readOnly: true } } } },
      true,
    );
    child.kill("SIGINT");
    expect(await exited(child), output()).toBe(130);
    expect(web.methods).toContain("DELETE");
  });

  it("exits when stdin closes at the follow-up prompt", async () => {
    const { child, output } = await startOperator(
      {
        docs: {
          command: process.execPath,
          args: [fakeServer, "ok"],
          tools: { echo: { readOnly: true } },
        },
      },
      false,
    );
    await waitFor(
      () => output().includes("follow-up"),
      () => output(),
    );
    child.stdin?.end();
    expect(await exited(child), output()).toBe(0);
  });

  it("never reads --model's missing value as an MCP flag", async () => {
    const { child, output } = await spawnOperator({}, false, (config) => [
      "--model",
      "--mcp-config",
      `${config}.missing`,
    ]);
    expect(await exited(child), output()).toBe(1);
    expect(output()).toContain("--model requires a value, not --mcp-config.");
    expect(output()).not.toContain("MCP config");
  });

  it("records the MCP config on the session and keeps it in the Herdr restart command", async () => {
    const { child, output, root, config } = await startOperator(
      {
        docs: {
          command: process.execPath,
          args: [fakeServer, "ok"],
          tools: { echo: { readOnly: true } },
        },
      },
      true,
      { herdrPane: true },
    );
    const report = output()
      .split("\n")
      .filter((line) => line.startsWith("HERDR "))
      .map((line) => JSON.parse(line.slice("HERDR ".length)))
      .at(-1);
    const sessionId = report.session.id;
    expect(report.session.resumeArgv.slice(-2)).toEqual([
      "--mcp-config",
      config,
    ]);
    const saved = JSON.parse(
      await readFile(
        join(root, ".pensar", "sessions", sessionId, "session.json"),
        "utf8",
      ),
    );
    expect(saved.config.mcp).toEqual({
      configPath: config,
      fingerprint: expect.stringMatching(/^[0-9a-f]{64}$/),
      readOnlyOnly: true,
    });
    child.kill("SIGINT");
    await exited(child);
  });
});
