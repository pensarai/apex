const KEYRING_SERVICE = "pensar-apex";

export const SECRET_FIELDS = [
  "accessToken",
  "refreshToken",
  "pensarAPIKey",
  "gatewaySigningKey",
] as const;

export type SecretField = (typeof SECRET_FIELDS)[number];

export type CredentialRecord = Partial<Record<SecretField, string | null>>;

type CredentialStoreMode = "auto" | "keyring" | "file";

const CREDENTIAL_STORE_MODES: readonly CredentialStoreMode[] = [
  "auto",
  "keyring",
  "file",
];

export interface CredentialKeyring {
  getRecord(recordId: string): CredentialRecord | null;
  setRecord(recordId: string, record: CredentialRecord): void;
  deleteRecord(recordId: string): void;
}

function requestedMode(): CredentialStoreMode {
  const value = process.env.PENSAR_CREDENTIAL_STORE?.trim().toLowerCase();
  if (!value) return "auto";
  const mode = CREDENTIAL_STORE_MODES.find((candidate) => candidate === value);
  if (!mode) {
    throw new Error(
      `PENSAR_CREDENTIAL_STORE must be one of ${CREDENTIAL_STORE_MODES.join(", ")} (got "${value}").`,
    );
  }
  return mode;
}

function parseRecord(raw: string | null): CredentialRecord | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return null;
    }
    const record: CredentialRecord = {};
    for (const field of SECRET_FIELDS) {
      const value = (parsed as Record<string, unknown>)[field];
      if (typeof value === "string") {
        record[field] = value;
      } else if (value === null) {
        record[field] = null;
      }
    }
    return record;
  } catch {
    return null;
  }
}

async function openKeyring(): Promise<CredentialKeyring> {
  const { Entry } = await import("@napi-rs/keyring");
  // Pinned to Secret Service: the kernel keyring fallback loses credentials on reboot.
  const entry = (account: string) =>
    new Entry(KEYRING_SERVICE, account, { linux: { store: "secret-service" } });
  // Linux without a Secret Service daemon fails here rather than on the first write.
  entry("credentials:probe").getPassword();
  return {
    getRecord: (recordId) =>
      parseRecord(entry(`credentials:${recordId}`).getPassword()),
    setRecord: (recordId, record) => {
      entry(`credentials:${recordId}`).setPassword(JSON.stringify(record));
    },
    deleteRecord: (recordId) => {
      try {
        entry(`credentials:${recordId}`).deleteCredential();
      } catch {
        // Ignore missing/already-deleted entries during cleanup.
      }
    },
  };
}

let resolvedKeyring: Promise<CredentialKeyring | null> | undefined;

/**
 * The OS keyring (macOS Keychain, Windows Credential Manager, Secret Service),
 * or null when credentials stay in the owner-only config file. `auto` falls
 * back to the file on machines without a keyring, such as headless CI.
 */
export function credentialKeyring(): Promise<CredentialKeyring | null> {
  resolvedKeyring ??= (async () => {
    const mode = requestedMode();
    if (mode === "file") return null;
    try {
      return await openKeyring();
    } catch (error) {
      if (mode === "keyring") {
        throw new Error(
          `PENSAR_CREDENTIAL_STORE=keyring, but the OS keyring is unavailable: ${error instanceof Error ? error.message : String(error)}`,
        );
      }
      return null;
    }
  })();
  return resolvedKeyring;
}
