import { createHash } from "node:crypto";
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
 * without MCP unchanged.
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
    fingerprint: mcpConfigFingerprint(config),
  };
  return readOnlyOnly ? { ...record, readOnlyOnly: true } : record;
}

/**
 * Identifies what a config resolved to: its servers, their endpoints or
 * commands, allowlists and read-only marks. Header and env values are left
 * out, so the session record holds no credential.
 */
function mcpConfigFingerprint(config: McpConfig): string {
  const servers = config.servers.map((server) => ({
    name: server.name,
    ...(server.transport === "http"
      ? { url: server.url }
      : { command: server.command, args: server.args, cwd: server.cwd }),
    tools: Object.keys(server.tools)
      .sort()
      .map((tool) => [tool, server.tools[tool]!.readOnly]),
  }));
  return createHash("sha256").update(JSON.stringify(servers)).digest("hex");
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
  if (record.fingerprint !== mcpConfigFingerprint(loaded)) {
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
