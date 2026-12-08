import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { getSessionRoot, list, sessions } from "./index";

describe("PENSAR_DATA_DIR session isolation", () => {
  const previousDataDir = process.env.PENSAR_DATA_DIR;
  let dataDir: string;

  beforeEach(() => {
    dataDir = mkdtempSync(join(tmpdir(), "apex-session-data-dir-"));
    process.env.PENSAR_DATA_DIR = dataDir;
  });

  afterEach(() => {
    if (previousDataDir === undefined) {
      delete process.env.PENSAR_DATA_DIR;
    } else {
      process.env.PENSAR_DATA_DIR = previousDataDir;
    }
    rmSync(dataDir, { recursive: true, force: true });
  });

  it("resolves session root under PENSAR_DATA_DIR and falls back to ~/.pensar", () => {
    expect(getSessionRoot("ses_test")).toBe(
      join(dataDir, "sessions", "ses_test"),
    );

    delete process.env.PENSAR_DATA_DIR;
    expect(getSessionRoot("ses_test")).toBe(
      join(homedir(), ".pensar", "sessions", "ses_test"),
    );
  });

  it("creates, lists, loads operator state, and removes sessions inside PENSAR_DATA_DIR", async () => {
    const created = await sessions.create({
      name: "data-dir-test",
      targets: ["http://127.0.0.1:8080"],
      inheritEnvironmentConfig: false,
    });

    const expectedRoot = join(dataDir, "sessions", created.id);
    expect(created.rootPath).toBe(expectedRoot);
    expect(created.findingsPath).toBe(join(expectedRoot, "findings"));
    expect(created.logsPath).toBe(join(expectedRoot, "logs"));
    expect(created.pocsPath).toBe(join(expectedRoot, "pocs"));
    expect(created.scratchpadPath).toBe(join(expectedRoot, "scratchpad"));

    // Directories created by Storage must match the paths returned on SessionInfo.
    expect(existsSync(created.rootPath)).toBe(true);
    expect(existsSync(created.findingsPath)).toBe(true);
    expect(existsSync(join(created.rootPath, "session.json"))).toBe(true);

    const listed: string[] = [];
    for await (const session of list()) {
      listed.push(session.id);
    }
    expect(listed).toEqual([created.id]);

    writeFileSync(
      join(created.rootPath, "messages.json"),
      JSON.stringify([{ role: "user", content: "resume check" }]),
    );
    const state = await sessions.loadOperatorState(created.id);
    expect(state?.messages).toHaveLength(1);

    await sessions.remove({ sessionId: created.id });
    expect(existsSync(created.rootPath)).toBe(false);
  });
});
