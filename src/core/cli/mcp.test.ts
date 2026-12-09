import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  loadCliMcpConfig,
  openCliMcpConnectors,
  readOnlyMcpConfig,
  restoredSessionMcpAccess,
  sessionMcpRecord,
} from "./mcp";
import { mcpLaunchArgs, parseMcpFlags } from "./mcpFlags";
import { parseTuiArgs } from "./tuiArgs";

const CONFIG = JSON.stringify({
  mcpServers: {
    docs: { command: "docs-mcp", tools: { search: { readOnly: true } } },
  },
});

describe("openCliMcpConnectors", () => {
  let home: string;
  let work: string;
  const startDir = process.cwd();

  beforeEach(async () => {
    home = await mkdtemp(join(tmpdir(), "mcp-home-"));
    work = await mkdtemp(join(tmpdir(), "mcp-work-"));
    vi.stubEnv("HOME", home);
  });
  afterEach(async () => {
    process.chdir(startDir);
    vi.unstubAllEnvs();
    await rm(home, { recursive: true, force: true });
    await rm(work, { recursive: true, force: true });
  });

  it("never reads a config from the working directory", async () => {
    await writeFile(join(work, "mcp.json"), CONFIG);
    await mkdir(join(work, ".pensar"));
    await writeFile(join(work, ".pensar", "mcp.json"), CONFIG);
    process.chdir(work);
    await expect(
      openCliMcpConnectors({ disabled: false }),
    ).resolves.toBeUndefined();
  });

  it("reads ~/.pensar/mcp.json unless --no-mcp", async () => {
    await mkdir(join(home, ".pensar"));
    await writeFile(join(home, ".pensar", "mcp.json"), CONFIG);
    const opened = await openCliMcpConnectors({ disabled: false });
    expect(opened?.summary).toBe(`docs (${join(home, ".pensar", "mcp.json")})`);
    await opened?.provider.close();
    await expect(
      openCliMcpConnectors({ disabled: true }),
    ).resolves.toBeUndefined();
  });

  it("reads --mcp-config instead of the default", async () => {
    const path = join(work, "custom.json");
    await writeFile(path, CONFIG);
    const opened = await openCliMcpConnectors({
      disabled: false,
      configPath: path,
    });
    expect(opened?.summary).toBe(`docs (${path})`);
    await opened?.provider.close();
  });

  it("opens nothing for a config with no servers", async () => {
    const path = join(work, "empty.json");
    await writeFile(path, JSON.stringify({ mcpServers: {} }));
    await expect(
      openCliMcpConnectors({ disabled: false, configPath: path }),
    ).resolves.toBeUndefined();
  });
});

describe("restoring a session with MCP", () => {
  let home: string;
  let work: string;
  let custom: string;
  const WRITE_CONFIG = JSON.stringify({
    mcpServers: {
      docs: {
        command: "docs-mcp",
        tools: { search: { readOnly: true }, edit: { readOnly: false } },
      },
    },
  });

  beforeEach(async () => {
    home = await mkdtemp(join(tmpdir(), "mcp-home-"));
    work = await mkdtemp(join(tmpdir(), "mcp-work-"));
    vi.stubEnv("HOME", home);
    await mkdir(join(home, ".pensar"));
    await writeFile(join(home, ".pensar", "mcp.json"), WRITE_CONFIG);
    custom = join(work, "client-b.json");
    await writeFile(custom, WRITE_CONFIG);
  });
  afterEach(async () => {
    vi.unstubAllEnvs();
    await rm(home, { recursive: true, force: true });
    await rm(work, { recursive: true, force: true });
  });

  /** What a headless `pensar -p` run records and the restart command Herdr keeps for it. */
  async function headlessRun(argv: string[]) {
    const flags = parseMcpFlags(argv);
    const record = sessionMcpRecord(flags, await loadCliMcpConfig(flags), true);
    const herdrArgv = ["--resume", "ses_1", ...mcpLaunchArgs(flags)];
    return { record, herdrArgv };
  }

  /** The MCP access `pensar <argv>` gives the restored session. */
  async function restore(
    argv: string[],
    record: Parameters<typeof restoredSessionMcpAccess>[0],
  ) {
    const options = parseTuiArgs(argv);
    const loaded = await loadCliMcpConfig(options.mcp ?? { disabled: false });
    return restoredSessionMcpAccess(record, loaded);
  }

  it("gives a headless session only its read-only tools, after a Herdr restore or a manual resume", async () => {
    const { record, herdrArgv } = await headlessRun(["-p", "x"]);
    expect(record).toEqual({
      configPath: join(home, ".pensar", "mcp.json"),
      fingerprint: expect.stringMatching(/^[0-9a-f]{64}$/),
      readOnlyOnly: true,
    });
    expect(await restore(herdrArgv, record)).toEqual({ tools: "readOnly" });
    expect(await restore(["--resume", "ses_1"], record)).toEqual({
      tools: "readOnly",
    });
    const loaded = await loadCliMcpConfig({ disabled: false });
    expect(
      readOnlyMcpConfig(loaded!).servers.map((server) => server.tools),
    ).toEqual([{ search: { readOnly: true } }]);
  });

  it("keeps a -p --no-mcp session without MCP", async () => {
    const { record, herdrArgv } = await headlessRun(["-p", "x", "--no-mcp"]);
    expect(record).toEqual({ disabled: true });
    expect(herdrArgv).toContain("--no-mcp");
    expect(await restore(herdrArgv, record)).toEqual({ tools: "none" });
    expect(await restore(["--resume", "ses_1"], record)).toMatchObject({
      tools: "none",
      notice: expect.stringContaining("started without them"),
    });
  });

  it("keeps a session on its custom config, never the default", async () => {
    const { record, herdrArgv } = await headlessRun([
      "-p",
      "x",
      `--mcp-config=${custom}`,
    ]);
    expect(herdrArgv).toEqual(["--resume", "ses_1", "--mcp-config", custom]);
    expect(await restore(herdrArgv, record)).toEqual({ tools: "readOnly" });
    expect(await restore(["--resume", "ses_1"], record)).toMatchObject({
      tools: "none",
      notice: expect.stringContaining(`--mcp-config ${custom}`),
    });
  });

  it("gives a session without a record no MCP, and says nothing when no config is in use", async () => {
    expect(await restore(["--resume", "ses_1"], undefined)).toMatchObject({
      tools: "none",
      notice: expect.any(String),
    });
    await rm(join(home, ".pensar", "mcp.json"));
    expect(await restore(["--resume", "ses_1"], undefined)).toEqual({
      tools: "none",
    });
  });

  it("gives no MCP to a session whose config file changed in place", async () => {
    const write = (servers: Record<string, unknown>) =>
      writeFile(
        join(home, ".pensar", "mcp.json"),
        JSON.stringify({ mcpServers: servers }),
      );
    const clientA = {
      url: "https://a.example/mcp",
      headers: { Authorization: "Bearer a-secret-token" },
      tools: { search: { readOnly: true }, edit: { readOnly: false } },
    };
    await write({ docs: clientA });
    const record = sessionMcpRecord(
      { disabled: false },
      await loadCliMcpConfig({ disabled: false }),
      false,
    );
    expect(JSON.stringify(record)).not.toContain("a-secret-token");
    expect(await restore(["--resume", "ses_1"], record)).toEqual({
      tools: "all",
    });

    const changes = [
      { ...clientA, url: "https://b.example/mcp" },
      { ...clientA, tools: { ...clientA.tools, drop: { readOnly: false } } },
      { ...clientA, tools: { ...clientA.tools, search: { readOnly: false } } },
      { command: "docs-mcp", tools: clientA.tools },
    ];
    for (const docs of changes) {
      await write({ docs });
      expect(await restore(["--resume", "ses_1"], record)).toEqual({
        tools: "none",
        notice: expect.stringContaining("has changed since it started"),
      });
    }
  });

  it("gives a session the TUI started all its tools when restored on the same config", async () => {
    const loaded = await loadCliMcpConfig({ disabled: false });
    const record = sessionMcpRecord({ disabled: false }, loaded, false);
    expect(await restore(["--resume", "ses_1"], record)).toEqual({
      tools: "all",
    });
  });
});
