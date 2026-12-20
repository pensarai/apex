import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const keychain = new Map<string, string>();
const entryOptions: ({ linux?: { store?: string } } | undefined)[] = [];
let keyringAvailable = true;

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
    expect(keychain.get("pensar-apex/refreshToken")).toBe("refresh_1");
    expect(await config.readStoredTokens()).toEqual({
      accessToken: "access_1",
      refreshToken: "refresh_1",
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
    expect(fileContents()).toEqual({ responsibleUseAccepted: true });
    expect(keychain.get("pensar-apex/pensarAPIKey")).toBe("pensar_key");
    expect(keychain.get("pensar-apex/gatewaySigningKey")).toBe("signing");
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
    expect(keychain.has("pensar-apex/accessToken")).toBe(false);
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
});
