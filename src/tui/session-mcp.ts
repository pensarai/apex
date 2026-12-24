import { type McpFlags, mcpLaunchArgs } from "../core/cli/mcpFlags";
import {
  createLocalMcpProvider,
  type LocalMcpProvider,
  type McpConfig,
} from "../core/mcpConnectors";
import type { OperatorMode } from "../core/operator";

export interface SessionMcpServers {
  /** The MCP flags a Herdr restart keeps. */
  launchArgs: readonly string[];
  /** The config gives sessions a tool that can change an external system. */
  hasWriteTools: boolean;
  /** A provider of the session's own, new or resumed; undefined without MCP. */
  openForSession(): LocalMcpProvider | undefined;
  /** Closes every provider still open, for process exit. */
  closeAll(): Promise<void>;
}

/**
 * The TUI's MCP servers, from this launch's flags. Each Apex session gets its
 * own provider, so a server that keeps state on its connection never carries
 * one session's data into another.
 */
export function createSessionMcpServers(
  config: McpConfig | undefined,
  flags: McpFlags,
): SessionMcpServers {
  const open = new Set<LocalMcpProvider>();
  return {
    launchArgs: mcpLaunchArgs(flags),
    hasWriteTools:
      config?.servers.some((server) =>
        Object.values(server.tools).some((policy) => !policy.readOnly),
      ) ?? false,
    openForSession() {
      if (!config) return undefined;
      const provider = createLocalMcpProvider(config);
      open.add(provider);
      return {
        ...provider,
        close: () => provider.close().finally(() => open.delete(provider)),
      };
    },
    closeAll: async () => {
      await Promise.all([...open].map((provider) => provider.close()));
    },
  };
}

/**
 * The mode a resumed session starts in: its saved mode, except that auto
 * approval resumes as manual when MCP gives the session write tools.
 */
export function resumedOperatorMode(
  saved: OperatorMode,
  mcp: Pick<SessionMcpServers, "hasWriteTools">,
): OperatorMode {
  return saved === "auto" && mcp.hasWriteTools ? "manual" : saved;
}

export const MANUAL_FOR_MCP_NOTICE =
  "Approval is manual: this session's MCP tools can change external systems. Switch to auto to approve them all again.";
