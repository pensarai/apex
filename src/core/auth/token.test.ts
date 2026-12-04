import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

function jwt(expiresInSeconds: number): string {
  const exp = Math.floor(Date.now() / 1000) + expiresInSeconds;
  const payload = Buffer.from(JSON.stringify({ exp })).toString("base64url");
  return `header.${payload}.signature`;
}

let homeDirectory: string;
let configFile: string;
let refreshCount: number;

function writeStoredConfig(contents: Record<string, unknown>) {
  writeFileSync(configFile, JSON.stringify(contents));
}

function readStoredConfig() {
  return JSON.parse(readFileSync(configFile, "utf8"));
}

async function freshTokenModule() {
  vi.resetModules();
  vi.doMock("node:os", async (importOriginal) => {
    const actual = await importOriginal<typeof import("node:os")>();
    const patched = { ...actual, homedir: () => homeDirectory };
    return { ...patched, default: patched };
  });
  return import("./token");
}

beforeEach(() => {
  homeDirectory = mkdtempSync(path.join(os.tmpdir(), "apex-token-test-"));
  const folder = path.join(homeDirectory, ".pensar");
  configFile = path.join(folder, "config.json");
  mkdirSync(folder);
  refreshCount = 0;

  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      if (url.endsWith("/api/cli/config")) {
        return Response.json({ workosClientId: "client_123" });
      }
      const { refresh_token } = JSON.parse(String(init?.body));
      if (refresh_token !== readStoredConfig().refreshToken) {
        return Response.json(
          { error: "invalid_grant", error_description: "Refresh token reused" },
          { status: 400 },
        );
      }
      refreshCount += 1;
      await new Promise((resolve) => setTimeout(resolve, 50));
      return Response.json({
        access_token: jwt(3600),
        refresh_token: `refresh_${refreshCount + 1}`,
      });
    }),
  );
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.doUnmock("node:os");
  vi.restoreAllMocks();
  rmSync(homeDirectory, { recursive: true, force: true });
});

describe("ensureValidToken", () => {
  it("spends a single-use refresh token once when several callers race", async () => {
    const expired = { accessToken: jwt(-60), refreshToken: "refresh_1" };
    writeStoredConfig(expired);
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});

    // Separate module instances stand in for separate pensar processes: they
    // share nothing in memory, only the config file and its lock.
    const processes = await Promise.all([
      freshTokenModule(),
      freshTokenModule(),
      freshTokenModule(),
    ]);
    const results = await Promise.all(
      processes.flatMap((token) => [
        token.ensureValidToken(expired),
        token.ensureValidToken(expired),
      ]),
    );

    expect(refreshCount).toBe(1);
    expect(errors).not.toHaveBeenCalled();
    const stored = readStoredConfig();
    expect(stored.refreshToken).toBe("refresh_2");
    for (const result of results) {
      expect(result).toEqual({ token: stored.accessToken, type: "workos" });
    }
  });

  it("uses a token another process already rotated instead of refreshing again", async () => {
    const rotated = jwt(3600);
    writeStoredConfig({ accessToken: rotated, refreshToken: "refresh_2" });
    const { ensureValidToken } = await freshTokenModule();

    const result = await ensureValidToken({
      accessToken: jwt(-60),
      refreshToken: "refresh_1",
    });

    expect(result).toEqual({ token: rotated, type: "workos" });
    expect(refreshCount).toBe(0);
  });

  it("refreshes ahead of expiry but keeps a still-valid token if refresh fails", async () => {
    const expiringSoon = jwt(120);
    writeStoredConfig({ accessToken: expiringSoon, refreshToken: "revoked" });
    vi.spyOn(console, "error").mockImplementation(() => {});
    vi.mocked(fetch).mockImplementation(async (url) =>
      String(url).endsWith("/api/cli/config")
        ? Response.json({ workosClientId: "client_123" })
        : Response.json({ error: "invalid_grant" }, { status: 400 }),
    );
    const { ensureValidToken } = await freshTokenModule();

    const result = await ensureValidToken({
      accessToken: expiringSoon,
      refreshToken: "revoked",
    });

    expect(result).toEqual({ token: expiringSoon, type: "workos" });
    expect(console.error).toHaveBeenCalledWith(
      expect.stringContaining("invalid_grant"),
    );
  });

  it.skipIf(process.platform === "win32")(
    "stores rotated tokens in an owner-only config file",
    async () => {
      writeStoredConfig({ accessToken: jwt(-60), refreshToken: "refresh_1" });
      const { ensureValidToken } = await freshTokenModule();

      await ensureValidToken(readStoredConfig());

      expect(statSync(configFile).mode & 0o777).toBe(0o600);
    },
  );
});
