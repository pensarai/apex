import {
  restoredSessionMcpAccess,
  type SessionMcp,
  sessionMcpRecord,
} from "../core/cli/mcp";
import { type McpFlags, mcpLaunchArgs } from "../core/cli/mcpFlags";
import {
  configuredValues,
  createLocalMcpProvider,
  type LocalMcpProvider,
  type McpConfig,
} from "../core/mcpConnectors";
import {
  type ConnectorMask,
  createConnectorMask,
} from "./components/shared/connector-mask";

export interface SessionMcpServers {
  /**
   * What a session the TUI creates records; undefined without MCP. Made on
   * first call, so a resume never needs the session key to be writable.
   */
  newSessionRecord(): SessionMcp | undefined;
  /** The MCP flags a Herdr restart keeps. */
  launchArgs: readonly string[];
  /** A provider of the new session's own; undefined without MCP. */
  openForNewSession(): LocalMcpProvider | undefined;
  /** A provider of the restored session's own, limited by its record, or why it gets none. */
  openForRestoredSession(record: SessionMcp | undefined): {
    provider?: LocalMcpProvider;
    notice?: string;
  };
  /** Closes every provider still open, for process exit. */
  closeAll(): Promise<void>;
  /** Masks the values the config gives any server in connector-call display. */
  mask: ConnectorMask;
}

/**
 * The TUI's MCP servers. Each Apex session gets its own provider, so a
 * server that keeps state on its connection never carries one session's
 * data into another.
 */
export function createSessionMcpServers(
  config: McpConfig | undefined,
  flags: McpFlags,
): SessionMcpServers {
  const open = new Set<LocalMcpProvider>();
  let newRecord: { value: SessionMcp | undefined } | undefined;
  const openProvider = (
    forSession: McpConfig,
    readOnlyOnly = false,
  ): LocalMcpProvider => {
    // Always the whole config, so every server's values are redacted.
    const provider = createLocalMcpProvider(forSession, { readOnlyOnly });
    open.add(provider);
    return {
      ...provider,
      close: () => provider.close().finally(() => open.delete(provider)),
    };
  };
  return {
    newSessionRecord() {
      newRecord ??= { value: sessionMcpRecord(flags, config, false) };
      return newRecord.value;
    },
    launchArgs: mcpLaunchArgs(flags),
    openForNewSession: () => (config ? openProvider(config) : undefined),
    openForRestoredSession(record) {
      const access = restoredSessionMcpAccess(record, config);
      if (access.tools === "none" || !config) {
        return "notice" in access ? { notice: access.notice } : {};
      }
      return {
        provider: openProvider(config, access.tools === "readOnly"),
      };
    },
    closeAll: async () => {
      await Promise.all([...open].map((provider) => provider.close()));
    },
    mask: createConnectorMask(configuredValues(config?.servers ?? [])),
  };
}
