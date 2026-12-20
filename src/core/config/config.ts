import { randomUUID } from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import type { ReasoningSetting } from "../ai";
import { type HoonifyModel, loadHoonifyModels } from "../hoonify";
import { getCurrentVersion } from "../installation";
import { discoverOllama, type OllamaCatalog } from "../ollama";
import { discoverBaseten } from "./baseten";
import {
  type CredentialKeyring,
  credentialKeyring,
  SECRET_FIELDS,
} from "./credential-store";
import {
  type CustomProviders,
  loadCustomProviders,
  parseCustomProviders,
} from "./customProviders";
import { withFileLock } from "./file-lock";

const DEFAULT_CONFIG: Config = {
  responsibleUseAccepted: false,
  defaultHeaders: { "User-Agent": "pensar-apex" },
};

export interface Config {
  version?: string;
  openAiAPIKey?: string | null;
  anthropicAPIKey?: string | null;
  googleAPIKey?: string | null;
  openRouterAPIKey?: string | null;
  concentrateAPIKey?: string | null;
  inferenceAPIKey?: string | null;
  inceptionAPIKey?: string | null;
  hoonifyAPIKey?: string | null;
  /** Runtime catalog; fetched using the current key and never persisted. */
  hoonifyModels?: HoonifyModel[];
  hoonifyCatalogError?: string;
  basetenCatalogError?: string;
  bedrockAPIKey?: string | null;
  pensarAPIKey?: string | null;
  customProviders?: CustomProviders;
  responsibleUseAccepted: boolean;
  // Remote execution providers
  daytonaAPIKey?: string | null;
  daytonaOrgId?: string | null;
  runloopAPIKey?: string | null;
  // Direct search
  braveAPIKey?: string | null;
  exaAPIKey?: string | null;
  // Local LLM
  localModelUrl?: string | null;
  localModelName?: string | null;
  /** Discovered on this machine; never persisted. */
  ollama?: OllamaCatalog;
  // Theme preferences
  theme?: string;
  themeMode?: "dark" | "light" | "auto";
  // Use the terminal's default background so a transparent terminal shows through.
  transparentBackground?: boolean;
  // Model preference
  selectedModelId?: string | null;
  recentModelIds?: string[];
  // Extended thinking / reasoning
  reasoningEnabled?: boolean;
  modelReasoning?: Record<string, ReasoningSetting>;
  openAIReasoningEffort?:
    | "none"
    | "minimal"
    | "low"
    | "medium"
    | "high"
    | "xhigh"
    | "max"
    | "ultra"
    | null;
  // Whitebox attack surface: when false, skip the @pensar/surface deterministic
  // enumeration path and use the legacy pages+apiEndpoints discovery agents.
  // Defaults to true when unset.
  surfaceIntegrationEnabled?: boolean;
  // Persistent goals (/goal in the operator). Defaults to true when unset.
  goalsEnabled?: boolean;
  // WorkOS CLI auth (replaces pensarAPIKey for new auth flow)
  accessToken?: string | null;
  refreshToken?: string | null;
  workspaceId?: string | null;
  workspaceSlug?: string | null;
  // Gateway request signing key (server-issued)
  gatewaySigningKey?: string | null;
  // Gateway URL for inference (server-issued, bypasses CloudFront timeout)
  gatewayUrl?: string | null;
  /** Snapshotted into every new session at create time. */
  defaultHeaders?: Record<string, string>;
  defaultHeadersUpdatedAt?: string;
}

function configPaths() {
  const folder = path.join(os.homedir(), ".pensar");
  return {
    folder,
    file: path.join(folder, "config.json"),
    lock: path.join(folder, "config.lock"),
    refreshLock: path.join(folder, "auth-refresh.lock"),
  };
}

async function resolveConfigFileTarget(file: string): Promise<string> {
  try {
    return await fs.realpath(file);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      try {
        const linkTarget = await fs.readlink(file);
        return path.resolve(path.dirname(file), linkTarget);
      } catch {
        return file;
      }
    }
    throw error;
  }
}

// The config holds credentials: owner-only, and never observed half-written.
// Follows symlinks so managed config links are updated in place instead of replaced.
async function writeConfigFile(file: string, config: Partial<Config>) {
  const target = await resolveConfigFileTarget(file);
  await fs.mkdir(path.dirname(target), { recursive: true, mode: 0o700 });
  const temporary = `${target}.${process.pid}.${randomUUID()}.tmp`;
  try {
    await fs.writeFile(temporary, JSON.stringify(config), { mode: 0o600 });
    await fs.rename(temporary, target);
  } finally {
    await fs.rm(temporary, { force: true });
  }
}

// Held only around local config read-modify-write — never across network calls.
async function withConfigLock<T>(fn: () => Promise<T>): Promise<T> {
  const { folder, lock } = configPaths();
  await fs.mkdir(folder, { recursive: true, mode: 0o700 });
  return withFileLock(lock, fn);
}

/** Run `fn` holding the auth-refresh lock shared by every pensar process. */
export async function withAuthRefreshLock<T>(fn: () => Promise<T>): Promise<T> {
  const { folder, refreshLock } = configPaths();
  await fs.mkdir(folder, { recursive: true, mode: 0o700 });
  return withFileLock(refreshLock, fn);
}

async function readConfigFile(file: string): Promise<Partial<Config> | null> {
  return fs
    .readFile(file, "utf8")
    .then((contents) => JSON.parse(contents))
    .catch((error) => {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw error;
    });
}

const READ_ONLY_ERRORS = new Set(["EROFS", "EACCES", "EPERM"]);

function hasFileSecrets(stored: Partial<Config>): boolean {
  return SECRET_FIELDS.some((field) => field in stored);
}

/** Moves secrets into the keyring; an explicit null in the file clears the keyring entry. */
function moveSecretsToKeyring(
  stored: Partial<Config>,
  keyring: CredentialKeyring,
) {
  for (const field of SECRET_FIELDS) {
    if (!(field in stored)) continue;
    const value = stored[field];
    if (value == null) keyring.delete(field);
    else keyring.set(field, value);
    delete stored[field];
  }
}

/**
 * Reads the config with keyring secrets overlaid, first moving any secrets
 * left in the file into the keyring. Holds the config lock so the file and
 * keyring halves of one update are never mixed.
 */
async function readWithKeyringSecrets(
  read: () => Promise<Partial<Config>>,
): Promise<Partial<Config>> {
  const keyring = await credentialKeyring();
  if (!keyring) return read();
  const overlay = (
    stored: Partial<Config>,
    options?: { preserveFileSecrets?: boolean },
  ) => {
    const merged = { ...stored };
    for (const field of SECRET_FIELDS) {
      if (options?.preserveFileSecrets && field in stored) {
        continue;
      }
      merged[field] = keyring.get(field);
    }
    return merged;
  };
  try {
    return await withConfigLock(async () => {
      const stored = await read();
      if (hasFileSecrets(stored)) {
        const { file } = configPaths();
        const current = await readConfigFile(file);
        if (current && hasFileSecrets(current)) {
          moveSecretsToKeyring(current, keyring);
          await writeConfigFile(file, current);
        }
      }
      return overlay(stored);
    });
  } catch (error) {
    // A read-only config directory can't hold the lock, so migration never ran;
    // preserve any secrets present in the file instead of overwriting them with
    // empty keyring entries.
    if (!READ_ONLY_ERRORS.has((error as NodeJS.ErrnoException).code ?? "")) {
      throw error;
    }
    return overlay(await read(), { preserveFileSecrets: true });
  }
}

/**
 * Persist rotated WorkOS tokens only if the stored refresh token still matches
 * the one that was exchanged. Prevents an in-flight refresh from undoing a
 * concurrent logout or clobbering a newer login.
 */
export async function commitRefreshedTokens(
  expectedRefreshToken: string,
  next: { accessToken: string; refreshToken: string },
): Promise<{
  saved: boolean;
  accessToken: string | null;
  workspaceId: string | null;
}> {
  const { file } = configPaths();
  return withConfigLock(async () => {
    const currentConfig: Partial<Config> =
      (await readConfigFile(file)) ?? DEFAULT_CONFIG;
    const keyring = await credentialKeyring();
    if (keyring) {
      if (hasFileSecrets(currentConfig)) {
        moveSecretsToKeyring(currentConfig, keyring);
        await writeConfigFile(file, currentConfig);
      }
      const storedRefreshToken = keyring.get("refreshToken");
      if (storedRefreshToken !== expectedRefreshToken) {
        return {
          saved: false,
          accessToken: keyring.get("accessToken") ?? null,
        };
      }
      keyring.set("accessToken", next.accessToken);
      keyring.set("refreshToken", next.refreshToken);
      return { saved: true, accessToken: next.accessToken };
    }
    if (currentConfig.refreshToken !== expectedRefreshToken) {
      return {
        saved: false,
        accessToken: currentConfig.accessToken ?? null,
        workspaceId: currentConfig.workspaceId ?? null,
      };
    }
    const newConfig = stripRetiredSettings({
      ...currentConfig,
      accessToken: next.accessToken,
      refreshToken: next.refreshToken,
    });
    delete newConfig.ollama;
    delete newConfig.hoonifyModels;
    delete newConfig.hoonifyCatalogError;
    delete newConfig.basetenCatalogError;
    await writeConfigFile(file, newConfig);
    return {
      saved: true,
      accessToken: next.accessToken,
      workspaceId: newConfig.workspaceId ?? null,
    };
  });
}

/** Where Pensar Console credentials are stored, for status output. */
export async function credentialStoreName(): Promise<string> {
  return (await credentialKeyring())
    ? "OS keyring"
    : configPaths().file.replace(os.homedir(), "~");
}

/** Remove every credential from the OS keyring, if one is in use. */
export async function clearKeyringCredentials(): Promise<void> {
  const keyring = await credentialKeyring();
  if (!keyring) return;
  for (const field of SECRET_FIELDS) keyring.delete(field);
}

/** The stored WorkOS tokens and workspace, read without provider discovery. */
export async function readStoredTokens(): Promise<
  Pick<Config, "accessToken" | "refreshToken" | "workspaceId">
> {
  const stored = await readWithKeyringSecrets(
    async () => (await readConfigFile(configPaths().file)) ?? {},
  );
  return {
    accessToken: stored.accessToken,
    refreshToken: stored.refreshToken,
    workspaceId: stored.workspaceId,
  };
}

export async function init() {
  const { folder, file } = configPaths();
  const dirExists = await fs
    .access(folder)
    .then(() => true)
    .catch(() => false);
  if (!dirExists) {
    await fs.mkdir(folder, { recursive: true, mode: 0o700 });
  }
  const fileExists = await fs
    .access(file)
    .then(() => true)
    .catch(() => false);
  if (!fileExists) {
    await withConfigLock(async () => {
      const created = await fs
        .access(file)
        .then(() => true)
        .catch(() => false);
      if (!created) await writeConfigFile(file, DEFAULT_CONFIG);
    });
  }

  const version = getCurrentVersion();
  return { ...DEFAULT_CONFIG, version };
}

/**
 * Parse a truthy/falsy env value. Returns undefined when unset so callers can
 * fall through to their own default. "0", "false", "no", "off" → false;
 * anything else non-empty → true.
 */
function parseBoolEnv(value: string | undefined): boolean | undefined {
  if (value === undefined || value === "") return undefined;
  const normalized = value.trim().toLowerCase();
  if (["0", "false", "no", "off"].includes(normalized)) return false;
  return true;
}

/**
 * Apply environment variable fallbacks for API keys.
 * Used by both `get()` and `init()` so fresh installs pick up env vars.
 */
function applyEnvFallbacks(parsedConfig: Partial<Config>): Config {
  const version = getCurrentVersion();
  return {
    ...parsedConfig,
    responsibleUseAccepted: parsedConfig.responsibleUseAccepted ?? false,
    defaultHeaders:
      parsedConfig.defaultHeaders ?? DEFAULT_CONFIG.defaultHeaders,
    surfaceIntegrationEnabled:
      parsedConfig.surfaceIntegrationEnabled ??
      parseBoolEnv(process.env.PENSAR_SURFACE_INTEGRATION),
    goalsEnabled:
      parsedConfig.goalsEnabled ?? parseBoolEnv(process.env.PENSAR_GOALS),
    version,
    customProviders: loadCustomProviders(parsedConfig.customProviders),
    openAiAPIKey: parsedConfig.openAiAPIKey ?? process.env.OPENAI_API_KEY,
    anthropicAPIKey:
      parsedConfig.anthropicAPIKey ?? process.env.ANTHROPIC_API_KEY,
    googleAPIKey:
      parsedConfig.googleAPIKey ?? process.env.GOOGLE_GENERATIVE_AI_API_KEY,
    openRouterAPIKey:
      parsedConfig.openRouterAPIKey ?? process.env.OPENROUTER_API_KEY,
    concentrateAPIKey:
      parsedConfig.concentrateAPIKey ?? process.env.CONCENTRATE_API_KEY,
    inferenceAPIKey:
      parsedConfig.inferenceAPIKey ?? process.env.INFERENCE_API_KEY,
    inceptionAPIKey:
      parsedConfig.inceptionAPIKey ?? process.env.INCEPTION_API_KEY,
    hoonifyAPIKey: parsedConfig.hoonifyAPIKey ?? process.env.HOONIFY_API_KEY,
    hoonifyModels: undefined,
    ollama: undefined,
    hoonifyCatalogError: undefined,
    bedrockAPIKey: parsedConfig.bedrockAPIKey ?? process.env.BEDROCK_API_KEY,
    pensarAPIKey: parsedConfig.pensarAPIKey ?? process.env.PENSAR_API_KEY,
    daytonaAPIKey: parsedConfig.daytonaAPIKey ?? process.env.DAYTONA_API_KEY,
    daytonaOrgId: parsedConfig.daytonaOrgId ?? process.env.DAYTONA_ORG_ID,
    runloopAPIKey: parsedConfig.runloopAPIKey ?? process.env.RUNLOOP_API_KEY,
    braveAPIKey: parsedConfig.braveAPIKey ?? process.env.BRAVE_API_KEY,
    exaAPIKey: parsedConfig.exaAPIKey ?? process.env.EXA_API_KEY,
  };
}

function stripRetiredSettings(
  config: Partial<Config> & Record<string, unknown>,
) {
  delete config.strikeMode;
  delete config.lanceMode;
  delete config.lanceBudget;
  delete config.findingPolicy;
  return config;
}

export async function get(): Promise<Config> {
  const { file } = configPaths();
  const exists = await fs
    .access(file)
    .then(() => true)
    .catch(() => false);
  if (!exists) await init();
  const parsedConfig = await readWithKeyringSecrets(async () =>
    exists
      ? stripRetiredSettings(JSON.parse(await fs.readFile(file, "utf8")))
      : DEFAULT_CONFIG,
  );
  const loaded = applyEnvFallbacks(parsedConfig);
  if (loaded.hoonifyAPIKey?.trim()) {
    try {
      loaded.hoonifyModels = await loadHoonifyModels(loaded.hoonifyAPIKey);
    } catch (error) {
      loaded.hoonifyCatalogError =
        error instanceof Error
          ? error.message
          : "Could not load Hoonify models.";
    }
  }
  try {
    loaded.customProviders = {
      ...(await discoverBaseten()),
      ...loaded.customProviders,
    };
  } catch (error) {
    loaded.basetenCatalogError =
      error instanceof Error
        ? error.message
        : "Could not discover Baseten models.";
  }
  loaded.ollama = await discoverOllama();
  return loaded;
}

export async function update(config: Partial<Config>) {
  if (config.customProviders !== undefined) {
    config = {
      ...config,
      customProviders: parseCustomProviders(config.customProviders),
    };
  }
  const { file } = configPaths();
  await withConfigLock(async () => {
    const exists = await fs
      .access(file)
      .then(() => true)
      .catch(() => false);
    const currentConfig = exists
      ? JSON.parse(await fs.readFile(file, "utf8"))
      : DEFAULT_CONFIG;
    const newConfig = stripRetiredSettings({ ...currentConfig, ...config });
    delete newConfig.ollama;
    delete newConfig.hoonifyModels;
    delete newConfig.hoonifyCatalogError;
    delete newConfig.basetenCatalogError;
    const keyring = await credentialKeyring();
    if (keyring) {
      for (const field of SECRET_FIELDS) {
        if (!(field in config)) continue;
        const value = config[field];
        if (value == null) keyring.delete(field);
        else keyring.set(field, value);
        delete newConfig[field];
      }
      moveSecretsToKeyring(newConfig, keyring);
    }
    await writeConfigFile(file, newConfig);
  });
}
