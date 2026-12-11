const KEYRING_SERVICE = "pensar-apex";

export const SECRET_FIELDS = [
  "accessToken",
  "refreshToken",
  "pensarAPIKey",
  "gatewaySigningKey",
] as const;

export type SecretField = (typeof SECRET_FIELDS)[number];

type CredentialStoreMode = "auto" | "keyring" | "file";

const CREDENTIAL_STORE_MODES: readonly CredentialStoreMode[] = [
  "auto",
  "keyring",
  "file",
];

export interface CredentialKeyring {
  get(field: SecretField): string | null;
  set(field: SecretField, value: string): void;
  delete(field: SecretField): void;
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

async function openKeyring(): Promise<CredentialKeyring> {
  const { Entry } = await import("@napi-rs/keyring");
  // Pinned to Secret Service: the kernel keyring fallback loses credentials on reboot.
  const entry = (field: SecretField) =>
    new Entry(KEYRING_SERVICE, field, { linux: { store: "secret-service" } });
  // Linux without a Secret Service daemon fails here rather than on the first write.
  entry("accessToken").getPassword();
  return {
    get: (field) => entry(field).getPassword(),
    set: (field, value) => entry(field).setPassword(value),
    delete: (field) => {
      entry(field).deleteCredential();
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
