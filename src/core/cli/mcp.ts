import {
  createLocalMcpProvider,
  type LocalMcpProvider,
  loadMcpConfig,
  type McpConfig,
} from "../mcpConnectors";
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
): Promise<{ provider: LocalMcpProvider; summary: string } | undefined> {
  const config = await loadCliMcpConfig(flags);
  if (!config) return undefined;
  const names = config.servers.map((server) => server.name).join(", ");
  return {
    provider: createLocalMcpProvider(config),
    summary: `${names} (${config.path})`,
  };
}
