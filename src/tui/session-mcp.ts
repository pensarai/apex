import {
  readOnlyMcpConfig,
  restoredSessionMcpAccess,
  type SessionMcp,
  sessionMcpRecord,
} from "../core/cli/mcp";
import { type McpFlags, mcpLaunchArgs } from "../core/cli/mcpFlags";
import {
  type Credential,
  createLocalMcpProvider,
  credentialValues,
  type LocalMcpProvider,
  type McpConfig,
  redactCredentials,
} from "../core/mcpConnectors";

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
  /**
   * `text` without the credentials the config gives any server, each marked
   * with the header or env name it is configured under.
   */
  redact(text: string): string;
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
  const credentials = credentialValues(config?.servers ?? []);
  // A name configured with different values on two servers also names its
  // server.
  const sentByName = new Map<string, Map<string, string>>();
  for (const { server, name, value, afterScheme } of credentials) {
    if (afterScheme) continue;
    const sent = sentByName.get(name) ?? new Map<string, string>();
    sent.set(server, value);
    sentByName.set(name, sent);
  }
  // A header's value after its scheme gets a mark of its own, so
  // "North Campus" and "Campus" never show alike.
  const markOf = ({ server, name, afterScheme }: Credential) => {
    const where =
      new Set(sentByName.get(name)?.values()).size > 1
        ? `${server}.${name}`
        : name;
    return afterScheme
      ? `[redacted:${where} after scheme]`
      : `[redacted:${where}]`;
  };
  let newRecord: { value: SessionMcp | undefined } | undefined;
  const openProvider = (forSession: McpConfig): LocalMcpProvider => {
    const provider = createLocalMcpProvider(forSession);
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
        provider: openProvider(
          access.tools === "readOnly" ? readOnlyMcpConfig(config) : config,
        ),
      };
    },
    closeAll: async () => {
      await Promise.all([...open].map((provider) => provider.close()));
    },
    redact: (text) => redactCredentials(text, credentials, markOf),
  };
}
