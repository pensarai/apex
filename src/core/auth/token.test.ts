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

  it("does not block config updates or undo logout while a refresh is in flight", async () => {
    const expired = { accessToken: jwt(-60), refreshToken: "refresh_1" };
    writeStoredConfig(expired);

    let releaseWorkOS!: () => void;
    let workOSReached!: () => void;
    const workOSStarted = new Promise<void>((resolve) => {
      workOSReached = resolve;
    });
    const workOSGate = new Promise<void>((resolve) => {
      releaseWorkOS = resolve;
    });

    vi.mocked(fetch).mockImplementation(async (url) => {
      if (String(url).endsWith("/api/cli/config")) {
        return Response.json({ workosClientId: "client_123" });
      }
      workOSReached();
      await workOSGate;
      return Response.json({
        access_token: jwt(3600),
        refresh_token: "refresh_stale_rotation",
      });
    });

    const { ensureValidToken } = await freshTokenModule();
    const { config: freshConfig } = await import("../config");

    const refreshPromise = ensureValidToken(expired);
    await workOSStarted;

    // Logout and settings writes take config.lock only, so they finish while
    // auth-refresh.lock is still held across the WorkOS network call.
    await freshConfig.update({
      accessToken: null,
      refreshToken: null,
      theme: "light",
    });
    expect(readStoredConfig()).toMatchObject({
      accessToken: null,
      refreshToken: null,
      theme: "light",
    });

    releaseWorkOS();
    const result = await refreshPromise;

    expect(result).toBeNull();
    expect(readStoredConfig()).toMatchObject({
      accessToken: null,
      refreshToken: null,
      theme: "light",
    });
  });

  it("does not clobber a newer login that completes while a refresh is in flight", async () => {
    const expired = { accessToken: jwt(-60), refreshToken: "refresh_1" };
    writeStoredConfig(expired);

    let releaseWorkOS!: () => void;
    let workOSReached!: () => void;
    const workOSStarted = new Promise<void>((resolve) => {
      workOSReached = resolve;
    });
    const workOSGate = new Promise<void>((resolve) => {
      releaseWorkOS = resolve;
    });

    vi.mocked(fetch).mockImplementation(async (url) => {
      if (String(url).endsWith("/api/cli/config")) {
        return Response.json({ workosClientId: "client_123" });
      }
      workOSReached();
      await workOSGate;
      return Response.json({
        access_token: jwt(3600),
        refresh_token: "refresh_old_rotation",
      });
    });

    const { ensureValidToken } = await freshTokenModule();
    const { config: freshConfig } = await import("../config");

    const refreshPromise = ensureValidToken(expired);
    await workOSStarted;

    const newerAccessToken = jwt(3600);
    await freshConfig.update({
      accessToken: newerAccessToken,
      refreshToken: "refresh_new_login",
    });

    releaseWorkOS();
    const result = await refreshPromise;

    expect(result).toEqual({ token: newerAccessToken, type: "workos" });
    expect(readStoredConfig()).toMatchObject({
      accessToken: newerAccessToken,
      refreshToken: "refresh_new_login",
    });
  });

  it("recovers after invalid_grant if another process rotated the stored tokens", async () => {
    const expired = { accessToken: jwt(-60), refreshToken: "refresh_1" };
    writeStoredConfig(expired);
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    const rotated = jwt(3600);

    vi.mocked(fetch).mockImplementation(async (url) => {
      if (String(url).endsWith("/api/cli/config")) {
        return Response.json({ workosClientId: "client_123" });
      }
      // Simulate an older unlocked process rotating the token while our request was in flight.
      writeStoredConfig({ accessToken: rotated, refreshToken: "refresh_2" });
      return Response.json({ error: "invalid_grant" }, { status: 400 });
    });

    const { ensureValidToken } = await freshTokenModule();
    const result = await ensureValidToken(expired);

    expect(result).toEqual({ token: rotated, type: "workos" });
    expect(errors).not.toHaveBeenCalled();
  });

  it("caps the refresh buffer for short-lived 5-minute WorkOS access tokens", async () => {
    const now = Math.floor(Date.now() / 1000);
    const jwtWithIat = (iat: number, exp: number) => {
      const encode = (value: object) =>
        Buffer.from(JSON.stringify(value)).toString("base64url");
      return `${encode({ alg: "RS256" })}.${encode({ iat, exp })}.sig`;
    };

    const fresh5MinToken = jwtWithIat(now - 30, now + 270);
    writeStoredConfig({
      accessToken: fresh5MinToken,
      refreshToken: "refresh_1",
    });

    const { ensureValidToken } = await freshTokenModule();
    const freshResult = await ensureValidToken({
      accessToken: fresh5MinToken,
      refreshToken: "refresh_1",
    });
    expect(freshResult).toEqual({ token: fresh5MinToken, type: "workos" });
    expect(refreshCount).toBe(0);

    const expiring5MinToken = jwtWithIat(now - 255, now + 45);
    writeStoredConfig({
      accessToken: expiring5MinToken,
      refreshToken: "refresh_1",
    });
    const expiringResult = await ensureValidToken({
      accessToken: expiring5MinToken,
      refreshToken: "refresh_1",
    });
    expect(expiringResult?.token).not.toBe(expiring5MinToken);
    expect(refreshCount).toBe(1);
  });
});

describe("refreshTokenAfterUnauthorized", () => {
  it("force-refreshes a rejected token and serializes concurrent 401s across processes", async () => {
    const rejected = jwt(1800);
    writeStoredConfig({ accessToken: rejected, refreshToken: "refresh_1" });

    const instances = await Promise.all([
      freshTokenModule(),
      freshTokenModule(),
      freshTokenModule(),
    ]);

    const results = await Promise.all(
      instances.flatMap((token) => [
        token.refreshTokenAfterUnauthorized(rejected),
        token.refreshTokenAfterUnauthorized(rejected),
      ]),
    );

    expect(refreshCount).toBe(1);
    const stored = readStoredConfig();
    expect(stored.refreshToken).toBe("refresh_2");
    expect(stored.accessToken).not.toBe(rejected);
    for (const result of results) {
      expect(result).toEqual({ token: stored.accessToken, type: "workos" });
    }
  });

  it("reuses a token already rotated on disk without calling WorkOS", async () => {
    const rejected = jwt(1800);
    const rotated = jwt(7200);
    writeStoredConfig({ accessToken: rotated, refreshToken: "refresh_2" });

    const { refreshTokenAfterUnauthorized } = await freshTokenModule();
    const result = await refreshTokenAfterUnauthorized(rejected);

    expect(refreshCount).toBe(0);
    expect(result).toEqual({ token: rotated, type: "workos" });
  });

  it("returns null when the user has logged out", async () => {
    writeStoredConfig({ accessToken: null, refreshToken: null });

    const { refreshTokenAfterUnauthorized } = await freshTokenModule();
    const result = await refreshTokenAfterUnauthorized(jwt(1800));

    expect(refreshCount).toBe(0);
    expect(result).toBeNull();
  });

  it("does not return a replacement login token when the workspace changed", async () => {
    const original = jwt(1800);
    const replacement = jwt(7200);
    writeStoredConfig({
      accessToken: replacement,
      refreshToken: "refresh_ws_b",
      workspaceId: "ws-b",
    });

    const { refreshTokenAfterUnauthorized } = await freshTokenModule();
    const result = await refreshTokenAfterUnauthorized(original, {
      workspaceId: "ws-a",
    });

    expect(refreshCount).toBe(0);
    expect(result).toBeNull();
  });

  it("does not fall back to a soon-expiring token after logout cleared config during proactive refresh", async () => {
    const soonExpiring = jwt(120);
    writeStoredConfig({
      accessToken: null,
      refreshToken: null,
      workspaceId: null,
    });

    const { ensureValidToken } = await freshTokenModule();
    const result = await ensureValidToken({
      accessToken: soonExpiring,
      refreshToken: "refresh_1",
      workspaceId: "ws-a",
    });

    expect(refreshCount).toBe(0);
    expect(result).toBeNull();
  });

  it("shares a failed refresh among concurrent 401 callers for the same rejected token", async () => {
    const rejected = jwt(1800);
    writeStoredConfig({ accessToken: rejected, refreshToken: "refresh_dead" });

    let releaseRefresh!: () => void;
    const refreshGate = new Promise<void>((resolve) => {
      releaseRefresh = resolve;
    });

    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string | URL) => {
        const url = typeof input === "string" ? input : input.toString();
        if (url.endsWith("/api/cli/config")) {
          return new Response(
            JSON.stringify({ workosClientId: "client_test" }),
            { status: 200 },
          );
        }
        refreshCount += 1;
        await refreshGate;
        return new Response(JSON.stringify({ error: "invalid_grant" }), {
          status: 400,
        });
      }),
    );

    const { refreshTokenAfterUnauthorized } = await freshTokenModule();
    const first = refreshTokenAfterUnauthorized(rejected);
    const second = refreshTokenAfterUnauthorized(rejected);
    releaseRefresh();

    expect(await Promise.all([first, second])).toEqual([null, null]);
    expect(refreshCount).toBe(1);
  });
});
