import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { parseMcpConfig } from "../core/mcpConnectors";
import { createSessionMcpServers, resumedOperatorMode } from "./session-mcp";

const FAKE_SERVER = fileURLToPath(
  new URL(
    "../core/mcpConnectors/testfixtures/fakeMcpServer.ts",
    import.meta.url,
  ),
);
const CONFIG_PATH = join(tmpdir(), "mcp.json");
const configWith = (tools: Record<string, { readOnly: boolean }>) =>
  parseMcpConfig(
    {
      mcpServers: {
        docs: { command: process.execPath, args: [FAKE_SERVER, "ok"], tools },
      },
    },
    CONFIG_PATH,
  );

const servers = createSessionMcpServers(
  configWith({ pid: { readOnly: true }, write_note: { readOnly: false } }),
  { disabled: false },
);
afterEach(() => servers.closeAll());

const pid = async (provider: ReturnType<typeof servers.openForSession>) =>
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
    const sessionA = servers.openForSession();
    const sessionB = servers.openForSession();
    await Promise.all([sessionA!.list(), sessionB!.list()]);
    expect(await pid(sessionA)).not.toBe(await pid(sessionB));

    await sessionA!.close();
    const sessionC = servers.openForSession();
    await sessionC!.list();
    expect(await pid(sessionC)).not.toBe(await pid(sessionB));
    expect(await pid(sessionB)).toBeTruthy();
  });

  it("gives every session, resumed or new, all the tools of this launch's config", async () => {
    const provider = servers.openForSession();
    expect((await provider!.list()).map((spec) => spec.name)).toEqual([
      "pid",
      "write_note",
    ]);
  });

  it("opens nothing without MCP, and keeps --no-mcp for a restart", () => {
    const none = createSessionMcpServers(undefined, { disabled: false });
    expect(none.openForSession()).toBeUndefined();
    expect(none.launchArgs).toEqual([]);
    expect(none.hasWriteTools).toBe(false);
    expect(
      createSessionMcpServers(undefined, { disabled: true }).launchArgs,
    ).toEqual(["--no-mcp"]);
  });
});

describe("resumedOperatorMode", () => {
  it("resumes an auto session in manual when MCP gives it write tools", () => {
    expect(servers.hasWriteTools).toBe(true);
    expect(resumedOperatorMode("auto", servers)).toBe("manual");
    expect(resumedOperatorMode("manual", servers)).toBe("manual");
    expect(resumedOperatorMode("plan", servers)).toBe("plan");
  });

  it("restores the saved mode with read-only MCP tools or none", () => {
    const readOnly = createSessionMcpServers(
      configWith({ pid: { readOnly: true } }),
      { disabled: false },
    );
    const none = createSessionMcpServers(undefined, { disabled: false });
    for (const mcp of [readOnly, none]) {
      expect(mcp.hasWriteTools).toBe(false);
      for (const mode of ["auto", "manual", "plan"] as const) {
        expect(resumedOperatorMode(mode, mcp)).toBe(mode);
      }
    }
  });
});
