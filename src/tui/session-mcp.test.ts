import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, afterEach, describe, expect, it, vi } from "vitest";
import { mcpSessionKeyPath } from "../core/cli/mcp";
import { parseMcpConfig } from "../core/mcpConnectors";
import { createSessionMcpServers } from "./session-mcp";

const FAKE_SERVER = fileURLToPath(
  new URL(
    "../core/mcpConnectors/testfixtures/fakeMcpServer.ts",
    import.meta.url,
  ),
);
const CONFIG_PATH = join(tmpdir(), "mcp.json");
const config = parseMcpConfig(
  {
    mcpServers: {
      docs: {
        command: process.execPath,
        args: [FAKE_SERVER, "ok"],
        tools: { pid: { readOnly: true }, write_note: { readOnly: false } },
      },
    },
  },
  CONFIG_PATH,
);

// The session record's key is made under the home directory.
const home = mkdtempSync(join(tmpdir(), "session-mcp-home-"));
vi.stubEnv("HOME", home);
vi.stubEnv("USERPROFILE", home);
afterAll(() => {
  vi.unstubAllEnvs();
  rmSync(home, { recursive: true, force: true });
});

const servers = createSessionMcpServers(config, { disabled: false });
afterEach(() => servers.closeAll());

const fingerprintOf = (record: ReturnType<typeof servers.newSessionRecord>) =>
  record && "fingerprint" in record ? record.fingerprint : "";

const pid = async (provider: ReturnType<typeof servers.openForNewSession>) =>
  (
    await provider!.invoke({
      connectionId: "docs",
      tool: "pid",
      input: {},
      toolCallId: "c1",
    })
  ).output;

describe("createSessionMcpServers", () => {
  it("never shares a live MCP connection between two Apex sessions", async () => {
    const sessionA = servers.openForNewSession();
    const sessionB = servers.openForRestoredSession(
      servers.newSessionRecord(),
    ).provider;
    await Promise.all([sessionA!.list(), sessionB!.list()]);
    expect(await pid(sessionA)).not.toBe(await pid(sessionB));

    await sessionA!.close();
    const sessionC = servers.openForNewSession();
    await sessionC!.list();
    expect(await pid(sessionC)).not.toBe(await pid(sessionB));
    expect(await pid(sessionB)).toBeTruthy();
  });

  it("gives a session restored from a headless start only the read-only tools", async () => {
    const { provider } = servers.openForRestoredSession({
      configPath: CONFIG_PATH,
      fingerprint: fingerprintOf(servers.newSessionRecord()),
      readOnlyOnly: true,
    });
    expect((await provider!.list()).map((spec) => spec.name)).toEqual(["pid"]);
    await expect(
      provider!.invoke({
        connectionId: "docs",
        tool: "write_note",
        input: {},
        toolCallId: "c1",
      }),
    ).rejects.toThrow(/not available/);
  });

  it("records the MCP choice on new sessions only when MCP is in use", () => {
    expect(servers.newSessionRecord()).toEqual({
      configPath: CONFIG_PATH,
      fingerprint: expect.stringMatching(/^[0-9a-f]{64}$/),
    });
    const none = createSessionMcpServers(undefined, { disabled: false });
    expect(none.newSessionRecord()).toBeUndefined();
    expect(none.openForNewSession()).toBeUndefined();
    expect(none.launchArgs).toEqual([]);
    expect(
      createSessionMcpServers(undefined, { disabled: true }).newSessionRecord(),
    ).toEqual({ disabled: true });
  });

  it("resumes without MCP when the session key is unreadable", () => {
    const record = servers.newSessionRecord();
    const key = readFileSync(mcpSessionKeyPath(), "utf8");
    writeFileSync(mcpSessionKeyPath(), "not a key");
    try {
      const resumed = createSessionMcpServers(config, { disabled: false });
      expect(resumed.openForRestoredSession(record)).toEqual({
        notice: expect.stringContaining("has changed since it started"),
      });
      expect(() => resumed.newSessionRecord()).toThrow(/session key/);
    } finally {
      writeFileSync(mcpSessionKeyPath(), key);
    }
  });

  it("redacts every server's configured credentials as they are sent", () => {
    const servers = createSessionMcpServers(
      parseMcpConfig(
        {
          mcpServers: {
            web: {
              url: "https://mcp.example.test/mcp",
              headers: { Authorization: " Bearer  sk-header-secret " },
              tools: { search: { readOnly: true } },
            },
            docs: {
              command: "docs-mcp",
              env: { DOCS_TOKEN: "sk-env-secret\n" },
              tools: { read: { readOnly: true } },
            },
          },
        },
        CONFIG_PATH,
      ),
      { disabled: false },
    );
    expect(servers.redact("to sk-header-secret and sk-env-secret")).toBe(
      "to [redacted:Authorization after scheme] and [redacted:DOCS_TOKEN]",
    );
    expect(
      createSessionMcpServers(undefined, { disabled: false }).redact("as is"),
    ).toBe("as is");
  });

  it("marks each configured value with its name, so different values stay apart", () => {
    const servers = createSessionMcpServers(
      parseMcpConfig(
        {
          mcpServers: {
            staging: {
              command: "files-mcp",
              env: { ENVIRONMENT: "staging", STAGE_ROOT: "/srv/data" },
              tools: { write: { readOnly: false } },
            },
            production: {
              command: "files-mcp",
              env: { ENVIRONMENT: "production" },
              tools: { write: { readOnly: false } },
            },
          },
        },
        CONFIG_PATH,
      ),
      { disabled: false },
    );
    expect(servers.redact("/srv/data/staging/out.csv")).toBe(
      "[redacted:STAGE_ROOT]/[redacted:staging.ENVIRONMENT]/out.csv",
    );
    expect(servers.redact("/srv/data/production/out.csv")).toBe(
      "[redacted:STAGE_ROOT]/[redacted:production.ENVIRONMENT]/out.csv",
    );
  });

  it("marks a header's value after its scheme apart from the whole value", () => {
    const servers = createSessionMcpServers(
      parseMcpConfig(
        {
          mcpServers: {
            files: {
              url: "https://mcp.example.test/mcp",
              headers: { "X-Region": "North Campus" },
              tools: { write: { readOnly: false } },
            },
          },
        },
        CONFIG_PATH,
      ),
      { disabled: false },
    );
    expect(servers.redact("North Campus/out.csv")).toBe(
      "[redacted:X-Region]/out.csv",
    );
    expect(servers.redact("Campus/out.csv")).toBe(
      "[redacted:X-Region after scheme]/out.csv",
    );
  });

  it("never reads a name's $& as the credential it replaces", () => {
    const servers = createSessionMcpServers(
      parseMcpConfig(
        {
          mcpServers: {
            files: {
              url: "https://mcp.example.test/mcp",
              headers: { "X-$&-Key": "sk-dollar-secret" },
              tools: { write: { readOnly: false } },
            },
          },
        },
        CONFIG_PATH,
      ),
      { disabled: false },
    );
    expect(servers.redact("send sk-dollar-secret")).toBe(
      "send [redacted:X-$&-Key]",
    );
  });
});
