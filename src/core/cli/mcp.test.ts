import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { openCliMcpConnectors } from "./mcp";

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
