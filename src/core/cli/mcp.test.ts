import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import {
  mkdir,
  mkdtemp,
  readFile,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  loadCliMcpConfig,
  mcpSessionKeyPath,
  openCliMcpConnectors,
  readOnlyMcpConfig,
  restoredSessionMcpAccess,
  sessionMcpRecord,
} from "./mcp";
import { mcpLaunchArgs, parseMcpFlags } from "./mcpFlags";
import { parseTuiArgs } from "./tuiArgs";

// Runs once, between a key file's creation and its contents being written.
let beforeKeyWritten: (() => void) | undefined;
let linksUnsupported = false;
vi.mock("node:fs", async (importOriginal) => {
  const fs = await importOriginal<typeof import("node:fs")>();
  const writeFileSync: typeof fs.writeFileSync = (file, data, options) => {
    const hook = beforeKeyWritten;
    if (!hook || !String(file).includes("mcp-session.key")) {
      return fs.writeFileSync(file, data, options);
    }
    beforeKeyWritten = undefined;
    fs.writeFileSync(file, "", options);
    hook();
    fs.writeFileSync(file, data);
  };
  const linkSync: typeof fs.linkSync = (existing, link) => {
    if (linksUnsupported) {
      throw Object.assign(new Error("EPERM: operation not permitted"), {
        code: "EPERM",
      });
    }
    return fs.linkSync(existing, link);
  };
  const mocked = { ...fs, writeFileSync, linkSync };
  return { ...mocked, default: mocked };
});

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
    vi.stubEnv("USERPROFILE", home);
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
    vi.stubEnv("USERPROFILE", home);
    await mkdir(join(home, ".pensar"));
    await writeFile(join(home, ".pensar", "mcp.json"), WRITE_CONFIG);
    custom = join(work, "client-b.json");
    await writeFile(custom, WRITE_CONFIG);
  });
  afterEach(async () => {
    beforeKeyWritten = undefined;
    linksUnsupported = false;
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

  describe("with credentials in the config", () => {
    const write = (
      headers: Record<string, string>,
      env: Record<string, string>,
    ) =>
      writeFile(
        join(home, ".pensar", "mcp.json"),
        JSON.stringify({
          mcpServers: {
            docs: {
              url: "https://a.example/mcp",
              headers,
              tools: { search: { readOnly: true } },
            },
            notes: {
              command: "notes-mcp",
              env,
              tools: { read: { readOnly: true } },
            },
          },
        }),
      );
    const newRecord = async () =>
      sessionMcpRecord(
        { disabled: false },
        await loadCliMcpConfig({ disabled: false }),
        false,
      );
    const changed = {
      tools: "none",
      notice: expect.stringContaining("has changed since it started"),
    };

    it("gives no MCP to a session whose header or env value changed", async () => {
      await write({ Authorization: "Bearer token-a" }, { API_KEY: "key-a" });
      const record = await newRecord();
      expect(await restore(["--resume", "ses_1"], record)).toEqual({
        tools: "all",
      });

      await write({ Authorization: "Bearer token-b" }, { API_KEY: "key-a" });
      expect(await restore(["--resume", "ses_1"], record)).toEqual(changed);
      await write({ Authorization: "Bearer token-a" }, { API_KEY: "key-b" });
      expect(await restore(["--resume", "ses_1"], record)).toEqual(changed);
      await write({ Authorization: "Bearer token-a" }, { API_KEY: "key-a" });
      expect(await restore(["--resume", "ses_1"], record)).toEqual({
        tools: "all",
      });
    });

    it("follows the headers as sent: names in any case, repeated values in order", async () => {
      await write({ "X-Tenant": "client-a", "x-tenant": "client-b" }, {});
      const record = await newRecord();
      await write({ "x-tenant": "client-b", "X-Tenant": "client-a" }, {});
      expect(await restore(["--resume", "ses_1"], record)).toEqual(changed);
      await write({ "X-TENANT": "client-a", "X-Tenant": "client-b" }, {});
      expect(await restore(["--resume", "ses_1"], record)).toEqual({
        tools: "all",
      });
    });

    it("never lets an overlapping launch read a half-written key", async () => {
      await write({ Authorization: "Bearer token-a" }, {});
      const config = await loadCliMcpConfig({ disabled: false });
      const launch = () => sessionMcpRecord({ disabled: false }, config, false);
      let overlapping: ReturnType<typeof launch> | undefined;
      beforeKeyWritten = () => {
        overlapping = launch();
      };
      const first = launch();
      expect(overlapping).toEqual(first);
      expect(await restore(["--resume", "ses_1"], first)).toEqual({
        tools: "all",
      });
    });

    it("makes the key where the filesystem has no hard links", async () => {
      await write({ Authorization: "Bearer token-a" }, {});
      linksUnsupported = true;
      const record = await newRecord();
      if (process.platform !== "win32") {
        expect((await stat(mcpSessionKeyPath())).mode & 0o777).toBe(0o600);
      }
      expect(await restore(["--resume", "ses_1"], record)).toEqual({
        tools: "all",
      });
    });

    it("resumes without MCP when a header in the config is no longer valid", async () => {
      await write({ "X-Tenant": "client-a" }, {});
      const record = await newRecord();
      await write({ "X Tenant": "client-a" }, {});
      expect(await restore(["--resume", "ses_1"], record)).toEqual(changed);
      expect(await newRecord()).toMatchObject({
        fingerprint: expect.stringMatching(/^[0-9a-f]{64}$/),
      });
    });

    it("recovers from a launch interrupted while making the key", async () => {
      await write({ Authorization: "Bearer token-a" }, {});
      const config = await loadCliMcpConfig({ disabled: false });
      const launch = () => sessionMcpRecord({ disabled: false }, config, false);
      beforeKeyWritten = () => {
        throw new Error("interrupted");
      };
      expect(launch).toThrow("interrupted");
      const record = launch();
      expect(await restore(["--resume", "ses_1"], record)).toEqual({
        tools: "all",
      });
    });

    it("records no secret, nor an unkeyed hash of one", async () => {
      const secrets = ["Bearer token-a", "token-a", "key-a"];
      await write({ Authorization: secrets[0]! }, { API_KEY: secrets[2]! });
      const saved = JSON.stringify(await newRecord());
      for (const secret of secrets) {
        expect(saved).not.toContain(secret);
        for (const algorithm of ["sha256", "sha1", "md5", "sha512"]) {
          for (const encoding of ["hex", "base64"] as const) {
            const digest = createHash(algorithm)
              .update(secret)
              .digest(encoding);
            expect(saved).not.toContain(digest);
          }
        }
      }
    });

    it("keeps one owner-only key per machine", async () => {
      await write({ Authorization: "Bearer token-a" }, {});
      const first = await newRecord();
      const key = await readFile(mcpSessionKeyPath(), "utf8");
      if (process.platform !== "win32") {
        expect((await stat(mcpSessionKeyPath())).mode & 0o777).toBe(0o600);
      }
      expect(await newRecord()).toEqual(first);
      expect(await readFile(mcpSessionKeyPath(), "utf8")).toBe(key);
    });

    it("makes no key for a session without MCP", async () => {
      expect(sessionMcpRecord({ disabled: false }, undefined, false)).toBe(
        undefined,
      );
      expect(sessionMcpRecord({ disabled: true }, undefined, false)).toEqual({
        disabled: true,
      });
      await expect(stat(mcpSessionKeyPath())).rejects.toThrow(/ENOENT/);
    });

    it("gives no MCP when the key is missing or unreadable", async () => {
      await write({ Authorization: "Bearer token-a" }, {});
      const record = await newRecord();
      await rm(mcpSessionKeyPath());
      expect(await restore(["--resume", "ses_1"], record)).toEqual(changed);
      await writeFile(mcpSessionKeyPath(), "not a key");
      expect(await restore(["--resume", "ses_1"], record)).toEqual(changed);
    });
  });

  it("gives a session the TUI started all its tools when restored on the same config", async () => {
    const loaded = await loadCliMcpConfig({ disabled: false });
    const record = sessionMcpRecord({ disabled: false }, loaded, false);
    expect(await restore(["--resume", "ses_1"], record)).toEqual({
      tools: "all",
    });
  });
});

describe("MCP tests", () => {
  // Windows resolves the home directory from USERPROFILE, not HOME: a test
  // that moves only HOME there reads and deletes the developer's own key.
  it("move USERPROFILE with HOME, so none touches the real home", () => {
    const src = fileURLToPath(new URL("../..", import.meta.url));
    const unisolated = readdirSync(src, { recursive: true, encoding: "utf8" })
      .filter((file) => /\.test\.tsx?$/.test(file))
      .map((file) => join(src, file))
      .filter((file) => {
        const text = readFileSync(file, "utf8");
        const stubs = (name: string) =>
          text.split(`vi.stubEnv("${name}",`).length - 1;
        return /mcp/i.test(text) && stubs("HOME") > stubs("USERPROFILE");
      })
      .map((file) => relative(src, file));
    expect(unisolated).toEqual([]);
  });
});
