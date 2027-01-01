import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import fsPromises from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const keychain = new Map<string, string>();
const entryOptions: ({ linux?: { store?: string } } | undefined)[] = [];
let keyringAvailable = true;
let setPasswordCalls = 0;

vi.mock("@napi-rs/keyring", () => ({
  Entry: class {
    private readonly key: string;
    constructor(
      service: string,
      account: string,
      options?: { linux?: { store?: string } },
    ) {
      this.key = `${service}/${account}`;
      entryOptions.push(options);
    }
    getPassword() {
      if (!keyringAvailable) throw new Error("Platform secure storage failure");
      return keychain.get(this.key) ?? null;
    }
    setPassword(value: string) {
      setPasswordCalls += 1;
      keychain.set(this.key, value);
    }
    deleteCredential() {
      return keychain.delete(this.key);
    }
  },
}));

vi.mock("../ollama", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../ollama")>()),
  discoverOllama: vi.fn(async () => undefined),
}));

let homeDirectory: string;

function configFile() {
  return path.join(homeDirectory, ".pensar", "config.json");
}

function fileContents() {
  return JSON.parse(readFileSync(configFile(), "utf8"));
}

async function loadConfig(store: string) {
  vi.stubEnv("PENSAR_CREDENTIAL_STORE", store);
  vi.resetModules();
  return import("./config");
}

beforeEach(() => {
  homeDirectory = mkdtempSync(path.join(os.tmpdir(), "apex-keyring-test-"));
  vi.spyOn(os, "homedir").mockReturnValue(homeDirectory);
  keychain.clear();
  entryOptions.length = 0;
  keyringAvailable = true;
  setPasswordCalls = 0;
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  rmSync(homeDirectory, { recursive: true, force: true });
});

describe("credential storage", () => {
  it("keeps Console credentials in the keyring and out of config.json", async () => {
    const config = await loadConfig("auto");
    await config.init();

    await config.update({
      accessToken: "access_1",
      refreshToken: "refresh_1",
      workspaceSlug: "windmill",
    });

    expect(fileContents()).not.toHaveProperty("accessToken");
    expect(fileContents()).not.toHaveProperty("refreshToken");
    expect(fileContents().workspaceSlug).toBe("windmill");
    const recordId = fileContents().credentialRecordId as string;
    expect(typeof recordId).toBe("string");
    expect(
      JSON.parse(keychain.get(`pensar-apex/credentials:${recordId}`) ?? "{}"),
    ).toEqual({
      accessToken: "access_1",
      refreshToken: "refresh_1",
    });
    expect(await config.readStoredTokens()).toEqual({
      accessToken: "access_1",
      refreshToken: "refresh_1",
      workspaceId: undefined,
    });
    const loaded = await config.get();
    expect(loaded.accessToken).toBe("access_1");
    expect(await config.credentialStoreName()).toBe("OS keyring");
  });

  it("moves plaintext credentials from an existing config into the keyring", async () => {
    mkdirSync(path.join(homeDirectory, ".pensar"));
    writeFileSync(
      configFile(),
      JSON.stringify({
        responsibleUseAccepted: true,
        pensarAPIKey: "pensar_key",
        gatewaySigningKey: "signing",
      }),
    );
    const config = await loadConfig("auto");

    const loaded = await config.get();

    expect(loaded.pensarAPIKey).toBe("pensar_key");
    const migrated = fileContents();
    expect(migrated.responsibleUseAccepted).toBe(true);
    expect(migrated).not.toHaveProperty("pensarAPIKey");
    expect(migrated).not.toHaveProperty("gatewaySigningKey");
    expect(typeof migrated.credentialRecordId).toBe("string");
    expect(
      JSON.parse(
        keychain.get(
          `pensar-apex/credentials:${migrated.credentialRecordId}`,
        ) ?? "{}",
      ),
    ).toEqual({
      pensarAPIKey: "pensar_key",
      gatewaySigningKey: "signing",
    });
  });

  it("applies a logout made in file mode once the keyring is used again", async () => {
    const keyringConfig = await loadConfig("auto");
    await keyringConfig.init();
    await keyringConfig.update({
      accessToken: "old_access",
      refreshToken: "old_refresh",
    });
    const fileConfig = await loadConfig("file");
    await fileConfig.update({
      pensarAPIKey: "pensar_key",
      accessToken: null,
      refreshToken: null,
    });

    const loaded = await (await loadConfig("auto")).get();

    expect(loaded.accessToken).toBeNull();
    expect(loaded.refreshToken).toBeNull();
    expect(loaded.pensarAPIKey).toBe("pensar_key");
    expect(keychain.size).toBe(1);
    const activeRecordId = fileContents().credentialRecordId as string;
    expect(
      JSON.parse(
        keychain.get(`pensar-apex/credentials:${activeRecordId}`) ?? "{}",
      ),
    ).toEqual({ pensarAPIKey: "pensar_key" });
    expect(fileContents()).not.toHaveProperty("accessToken");
  });

  it("pins Linux to Secret Service instead of the volatile kernel keyring", async () => {
    const config = await loadConfig("auto");
    await config.init();
    await config.update({ refreshToken: "refresh_1" });

    expect(entryOptions).toContainEqual({ linux: { store: "secret-service" } });
    expect(
      entryOptions.every(
        (options) => options?.linux?.store === "secret-service",
      ),
    ).toBe(true);
  });

  it.skipIf(process.getuid?.() === 0)(
    "reads settings and keyring secrets from a read-only config directory",
    async () => {
      const config = await loadConfig("auto");
      await config.init();
      await config.update({
        accessToken: "access_1",
        defaultHeaders: { "X-Team": "red" },
      });
      chmodSync(path.join(homeDirectory, ".pensar"), 0o500);

      try {
        const loaded = await config.get();

        expect(loaded.defaultHeaders).toMatchObject({ "X-Team": "red" });
        expect(loaded.accessToken).toBe("access_1");
      } finally {
        chmodSync(path.join(homeDirectory, ".pensar"), 0o700);
      }
    },
  );

  it.skipIf(process.getuid?.() === 0)(
    "preserves file credentials from a read-only config directory when the keyring is empty",
    async () => {
      mkdirSync(path.join(homeDirectory, ".pensar"));
      writeFileSync(
        configFile(),
        JSON.stringify({
          responsibleUseAccepted: true,
          pensarAPIKey: "pensar_ro_key",
          gatewaySigningKey: "signing_ro",
        }),
      );
      chmodSync(path.join(homeDirectory, ".pensar"), 0o500);

      try {
        const config = await loadConfig("auto");
        const loaded = await config.get();

        expect(loaded.pensarAPIKey).toBe("pensar_ro_key");
        expect(loaded.gatewaySigningKey).toBe("signing_ro");
        expect(loaded.accessToken).toBeNull();
        expect(keychain.size).toBe(0);
      } finally {
        chmodSync(path.join(homeDirectory, ".pensar"), 0o700);
      }
    },
  );

  it("removes keyring entries on logout", async () => {
    const config = await loadConfig("auto");
    await config.init();
    await config.update({ accessToken: "access_1", refreshToken: "refresh_1" });

    await config.update({ accessToken: null, refreshToken: null });

    expect(keychain.size).toBe(0);
    expect((await config.get()).accessToken).toBeNull();
  });

  it("falls back to the owner-only file when no keyring is available", async () => {
    keyringAvailable = false;
    const config = await loadConfig("auto");
    await config.init();

    await config.update({ refreshToken: "refresh_1" });

    expect(fileContents().refreshToken).toBe("refresh_1");
    expect(await config.credentialStoreName()).toBe("~/.pensar/config.json");
  });

  it("fails instead of writing plaintext when the keyring is required but unavailable", async () => {
    keyringAvailable = false;
    const config = await loadConfig("keyring");
    await config.init();

    await expect(config.update({ refreshToken: "refresh_1" })).rejects.toThrow(
      "PENSAR_CREDENTIAL_STORE=keyring",
    );
    expect(fileContents()).not.toHaveProperty("refreshToken");
  });

  it("never touches the keyring in file mode", async () => {
    const config = await loadConfig("file");
    await config.init();

    await config.update({ refreshToken: "refresh_1" });

    expect(keychain.size).toBe(0);
    expect(fileContents().refreshToken).toBe("refresh_1");
  });

  it("rejects an unknown store mode", async () => {
    const config = await loadConfig("vault");

    await expect(config.update({ refreshToken: "x" })).rejects.toThrow(
      "PENSAR_CREDENTIAL_STORE must be one of auto, keyring, file",
    );
  });

  it("rolls back a staged keyring record if atomic config rename fails during workspace switch", async () => {
    const config = await loadConfig("auto");
    await config.init();
    await config.update({
      pensarAPIKey: "key_ws_a",
      workspaceId: "ws_a",
      gatewaySigningKey: "signing_ws_a",
    });
    const originalRecordId = fileContents().credentialRecordId as string;

    const renameSpy = vi
      .spyOn(fsPromises, "rename")
      .mockRejectedValueOnce(new Error("EIO: simulated rename failure"));

    try {
      await expect(
        config.update({
          pensarAPIKey: "key_ws_b",
          workspaceId: "ws_b",
          gatewaySigningKey: "signing_ws_b",
        }),
      ).rejects.toThrow("EIO: simulated rename failure");
    } finally {
      renameSpy.mockRestore();
    }

    // Old workspace and credentials must remain intact and no orphaned staged record left behind.
    expect(fileContents().credentialRecordId).toBe(originalRecordId);
    expect(keychain.size).toBe(1);
    const loaded = await config.get();
    expect(loaded.workspaceId).toBe("ws_a");
    expect(loaded.pensarAPIKey).toBe("key_ws_a");
    expect(loaded.gatewaySigningKey).toBe("signing_ws_a");
  });

  it("rotates access and refresh tokens together in a single keyring write", async () => {
    const config = await loadConfig("auto");
    await config.init();
    await config.update({
      accessToken: "access_1",
      refreshToken: "refresh_1",
      workspaceId: "ws_1",
    });

    setPasswordCalls = 0;
    const result = await config.commitRefreshedTokens("refresh_1", {
      accessToken: "access_2",
      refreshToken: "refresh_2",
    });

    expect(result).toEqual({
      saved: true,
      accessToken: "access_2",
      workspaceId: "ws_1",
    });
    expect(setPasswordCalls).toBe(1);
    expect(keychain.size).toBe(1);
    expect(await config.readStoredTokens()).toEqual({
      accessToken: "access_2",
      refreshToken: "refresh_2",
      workspaceId: "ws_1",
    });
  });

  it("isolates separate config homes sharing the same OS keyring across login, refresh, and logout", async () => {
    const homeA = mkdtempSync(path.join(os.tmpdir(), "apex-keyring-home-a-"));
    const homeB = mkdtempSync(path.join(os.tmpdir(), "apex-keyring-home-b-"));
    try {
      vi.spyOn(os, "homedir").mockReturnValue(homeA);
      const configA = await loadConfig("auto");
      await configA.init();
      await configA.update({
        accessToken: "access_a_1",
        refreshToken: "refresh_a_1",
        workspaceId: "ws_a",
      });

      // Fresh home B must not inherit home A's keyring credentials.
      vi.spyOn(os, "homedir").mockReturnValue(homeB);
      const configB = await loadConfig("auto");
      await configB.init();
      expect((await configB.get()).accessToken).toBeNull();

      await configB.update({
        pensarAPIKey: "key_b",
        workspaceId: "ws_b",
      });
      expect(keychain.size).toBe(2);

      // Refresh and logout in home A must not affect home B.
      vi.spyOn(os, "homedir").mockReturnValue(homeA);
      const refreshedA = await configA.commitRefreshedTokens("refresh_a_1", {
        accessToken: "access_a_2",
        refreshToken: "refresh_a_2",
      });
      expect(refreshedA.saved).toBe(true);
      await configA.update({ accessToken: null, refreshToken: null });
      expect((await configA.get()).accessToken).toBeNull();

      vi.spyOn(os, "homedir").mockReturnValue(homeB);
      const loadedB = await configB.get();
      expect(loadedB.pensarAPIKey).toBe("key_b");
      expect(loadedB.workspaceId).toBe("ws_b");
      expect(keychain.size).toBe(1);
    } finally {
      rmSync(homeA, { recursive: true, force: true });
      rmSync(homeB, { recursive: true, force: true });
    }
  });

  it("clears a migrated keyring login when logging out in file mode without touching the keyring", async () => {
    const autoConfig = await loadConfig("auto");
    await autoConfig.init();
    await autoConfig.update({
      accessToken: "access_1",
      refreshToken: "refresh_1",
      workspaceId: "ws_1",
    });
    expect(keychain.size).toBe(1);

    // Switch to file mode: keyring must not be touched, yet credentialRecordId
    // signals to logout that a keyring session exists and disconnect() must run.
    const fileConfig = await loadConfig("file");
    entryOptions.length = 0;
    const fileLoaded = await fileConfig.get();
    expect(fileLoaded.credentialRecordId).toBeTruthy();
    expect(entryOptions.length).toBe(0);

    // Simulate disconnect() called by `pensar login logout` in file mode.
    await fileConfig.update({
      accessToken: null,
      refreshToken: null,
      pensarAPIKey: null,
      gatewaySigningKey: null,
      workspaceId: null,
      workspaceSlug: null,
    });
    expect(entryOptions.length).toBe(0);

    // Returning to auto mode must see the logged-out state and retire the old keyring record.
    const autoAfter = await loadConfig("auto");
    const loadedAfter = await autoAfter.get();
    expect(loadedAfter.accessToken).toBeNull();
    expect(loadedAfter.refreshToken).toBeNull();
    expect(keychain.size).toBe(0);
  });

  it("reports an error on clearKeyringCredentials if the keyring is unavailable for a tracked record and never adopts orphaned records", async () => {
    const config = await loadConfig("auto");
    await config.init();
    await config.update({ pensarAPIKey: "key_1" });
    expect(keychain.size).toBe(1);

    // Keyring becomes unavailable during uninstall in auto mode.
    keyringAvailable = false;
    const unavailableConfig = await loadConfig("auto");
    await expect(unavailableConfig.clearKeyringCredentials()).rejects.toThrow(
      "OS keyring could not be opened",
    );

    // Simulate uninstall deleting ~/.pensar despite the orphaned keyring record,
    // then a fresh install with keyring available again: must NOT adopt the orphan.
    rmSync(path.join(homeDirectory, ".pensar"), {
      recursive: true,
      force: true,
    });
    keyringAvailable = true;
    const freshConfig = await loadConfig("auto");
    const freshLoaded = await freshConfig.get();
    expect(freshLoaded.pensarAPIKey ?? null).toBeNull();
  });
});
