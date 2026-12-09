import { createHash, createHmac, randomBytes } from "node:crypto";
import {
  constants,
  copyFileSync,
  linkSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import {
  createLocalMcpProvider,
  type LocalMcpProvider,
  loadMcpConfig,
  type McpConfig,
} from "../mcpConnectors";
import type { SessionConfig } from "../session";
import type { McpFlags } from "./mcpFlags";

/**
 * The MCP config a command uses: from `--mcp-config`, else
 * `~/.pensar/mcp.json`, never the working directory. Undefined with
 * `--no-mcp` or no config. An invalid config throws before the run starts.
 */
export async function loadCliMcpConfig(
  flags: McpFlags,
): Promise<McpConfig | undefined> {
  if (flags.disabled) return undefined;
  const config = await loadMcpConfig(flags.configPath);
  if (!config || config.servers.length === 0) return undefined;
  return config;
}

/** The run's MCP connector provider, from {@link loadCliMcpConfig}. */
export async function openCliMcpConnectors(
  flags: McpFlags,
): Promise<
  { provider: LocalMcpProvider; summary: string; config: McpConfig } | undefined
> {
  const config = await loadCliMcpConfig(flags);
  if (!config) return undefined;
  const names = config.servers.map((server) => server.name).join(", ");
  return {
    provider: createLocalMcpProvider(config),
    summary: `${names} (${config.path})`,
    config,
  };
}

export type SessionMcp = NonNullable<SessionConfig["mcp"]>;

/**
 * What a new session records about its MCP servers, so a restore never
 * gives it others. Nothing when no config was in use, which keeps sessions
 * without MCP unchanged. Throws if the machine's session key can't be made.
 */
export function sessionMcpRecord(
  flags: McpFlags,
  config: McpConfig | undefined,
  readOnlyOnly: boolean,
): SessionMcp | undefined {
  if (flags.disabled) return { disabled: true };
  if (!config) return undefined;
  const record = {
    configPath: config.path,
    fingerprint: mcpConfigFingerprint(config, sessionKeyForNewSession()),
  };
  return readOnlyOnly ? { ...record, readOnlyOnly: true } : record;
}

/**
 * Identifies what a config resolved to: its servers, their endpoints or
 * commands, allowlists, read-only marks, and a keyed hash of their header and
 * env values. The record holds no credential, nor a hash anyone without the
 * key could test a guess against.
 */
function mcpConfigFingerprint(config: McpConfig, key: Buffer): string {
  const servers = config.servers.map((server) => ({
    name: server.name,
    ...(server.transport === "http"
      ? { url: server.url }
      : { command: server.command, args: server.args, cwd: server.cwd }),
    tools: Object.keys(server.tools)
      .sort()
      .map((tool) => [tool, server.tools[tool]!.readOnly]),
    secrets: createHmac("sha256", key)
      .update(
        JSON.stringify(
          server.transport === "http"
            ? sentHeaders(server.headers)
            : Object.entries(server.env).sort(([a], [b]) => (a < b ? -1 : 1)),
        ),
      )
      .digest("hex"),
  }));
  return createHash("sha256").update(JSON.stringify(servers)).digest("hex");
}

/** Headers as fetch sends them: names lowercased, a repeated name's values joined in order. */
function sentHeaders(headers: Record<string, string>): [string, string][] {
  const sent: [string, string][] = [];
  try {
    new Headers(headers).forEach((value, name) => {
      sent.push([name, value]);
    });
  } catch {
    // A header HTTP refuses is never sent, so the server can't connect; any
    // stable reading of it will do.
    return Object.entries(headers);
  }
  return sent;
}

const SESSION_KEY_BYTES = 32;

/** Keys the secrets in session fingerprints; made once per machine, owner-only. */
export function mcpSessionKeyPath(): string {
  return join(homedir(), ".pensar", "mcp-session.key");
}

/** The machine's session key, or undefined when it is missing or unreadable. */
function readSessionKey(): Buffer | undefined {
  try {
    const key = Buffer.from(
      readFileSync(mcpSessionKeyPath(), "utf8").trim(),
      "hex",
    );
    return key.length === SESSION_KEY_BYTES ? key : undefined;
  } catch {
    return undefined;
  }
}

function sessionKeyForNewSession(): Buffer {
  const existing = readSessionKey();
  if (existing) return existing;
  const path = mcpSessionKeyPath();
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  // Written aside and linked into place, so no launch sees a key half written.
  const draft = `${path}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
  try {
    writeFileSync(draft, randomBytes(SESSION_KEY_BYTES).toString("hex"), {
      flag: "wx",
      mode: 0o600,
    });
    try {
      linkSync(draft, path);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "EEXIST") throw error;
      // No hard links on this filesystem: an exclusive copy still never
      // replaces another launch's key, though it can be read half written.
      copyFileSync(draft, path, constants.COPYFILE_EXCL);
    }
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
  } finally {
    rmSync(draft, { force: true });
  }
  const key = readSessionKey();
  if (!key) throw new Error(`Cannot read the MCP session key ${path}`);
  return key;
}

export type SessionMcpAccess =
  | { tools: "all" | "readOnly" }
  | { tools: "none"; notice?: string };

/**
 * The MCP tools a restored session gets from the config this process loaded:
 * only that session's own config, and only its read-only tools when it
 * started headless, where nothing approved a change.
 */
export function restoredSessionMcpAccess(
  record: SessionMcp | undefined,
  loaded: McpConfig | undefined,
): SessionMcpAccess {
  if (!record || !("configPath" in record)) {
    return loaded
      ? {
          tools: "none",
          notice:
            "MCP servers are off for this session: it started without them.",
        }
      : { tools: "none" };
  }
  if (record.configPath !== loaded?.path) {
    return {
      tools: "none",
      notice: `MCP servers are off for this session: it started with ${record.configPath}. Resume it with --mcp-config ${record.configPath} to use them.`,
    };
  }
  const key = readSessionKey();
  if (!key || record.fingerprint !== mcpConfigFingerprint(loaded, key)) {
    return {
      tools: "none",
      notice: `MCP servers are off for this session: ${record.configPath} has changed since it started.`,
    };
  }
  return { tools: record.readOnlyOnly ? "readOnly" : "all" };
}

/** `config` with only the tools marked read-only, and only the servers that keep one. */
export function readOnlyMcpConfig(config: McpConfig): McpConfig {
  const servers = config.servers.flatMap((server) => {
    const tools = Object.fromEntries(
      Object.entries(server.tools).filter(([, policy]) => policy.readOnly),
    );
    return Object.keys(tools).length > 0 ? [{ ...server, tools }] : [];
  });
  return { ...config, servers };
}
