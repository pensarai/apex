import type { Client } from "@modelcontextprotocol/sdk/client/index.js";
import type {
  ConnectorToolCall,
  ConnectorToolProvider,
  ConnectorToolResult,
  ConnectorToolSpec,
} from "../connectors";
import { createLogger } from "../logger/structured";
import { redactSecretValues } from "../tools/backends/helpers";
import { scopedLogger } from "../util/lazyLogger";
import {
  type McpConfig,
  type McpServerConfig,
  mcpConnectorKey,
} from "./config";
import {
  DEFAULT_CLOSE_TIMEOUT_MS,
  type McpConnection,
  openMcpConnection,
  withTimeout,
} from "./connection";

const log = scopedLogger(() => createLogger("mcp-connectors"));

export const DEFAULT_CONNECT_TIMEOUT_MS = 30_000;
export const DEFAULT_CALL_TIMEOUT_MS = 120_000;
const MAX_TOOL_PAGES = 20;
/** GitLab's minimum for a masked variable. */
const MIN_SECRET_LENGTH = 8;

export interface LocalMcpProviderOptions {
  connectTimeoutMs?: number;
  callTimeoutMs?: number;
  closeTimeoutMs?: number;
  /** Closes the provider when aborted. */
  abortSignal?: AbortSignal;
}

export interface LocalMcpProvider extends ConnectorToolProvider {
  secretValues: string[];
  close(): Promise<void>;
}

interface Connection {
  server: McpServerConfig;
  mcp: McpConnection;
}

/**
 * Connects to the configured MCP servers on the first `list()` and exposes
 * only their allowlisted tools, with the read-only flag the config declares.
 * A server that fails to start, times out or lists badly is left out with a
 * warning; the other servers' tools still load.
 */
export function createLocalMcpProvider(
  config: McpConfig,
  options: LocalMcpProviderOptions = {},
): LocalMcpProvider {
  const connectTimeoutMs =
    options.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS;
  const callTimeoutMs = options.callTimeoutMs ?? DEFAULT_CALL_TIMEOUT_MS;
  const closeTimeoutMs = options.closeTimeoutMs ?? DEFAULT_CLOSE_TIMEOUT_MS;
  const secretValues = mcpSecretValues(config.servers);

  let closed = false;
  const opened = new Set<Connection>();
  const connections = new Map<string, Connection>();
  const reconnecting = new Map<string, Promise<Connection>>();
  let specs: Promise<ConnectorToolSpec[]> | undefined;

  // A shutdown during a failed start's cleanup waits on the same close
  // instead of ending the HTTP session a second time.
  const release = (conn: Connection) =>
    conn.mcp.close().then(() => {
      opened.delete(conn);
    });

  const openConnection = (server: McpServerConfig): Connection => ({
    server,
    mcp: openMcpConnection(server, {
      name: server.name,
      secretValues,
      closeTimeoutMs,
    }),
  });

  /** Connects, then lists the tools, which also loads their output validators. */
  const start = async (conn: Connection): Promise<OfferedTool[]> => {
    await conn.mcp.connect(connectTimeoutMs);
    return withTimeout(
      listAllTools(conn.mcp.client),
      connectTimeoutMs,
      `did not list its tools within ${connectTimeoutMs} ms`,
    );
  };

  const loadServer = async (
    server: McpServerConfig,
  ): Promise<ConnectorToolSpec[]> => {
    let conn: Connection | undefined;
    try {
      conn = openConnection(server);
      opened.add(conn);
      const offered = await start(conn);
      if (closed) {
        await release(conn);
        return [];
      }
      connections.set(server.name, conn);
      return allowlistedSpecs(server, offered);
    } catch (error) {
      if (conn) await release(conn);
      if (closed) return [];
      const tail = conn?.mcp.stderrTail();
      log.warn("MCP server unavailable; continuing without its tools", {
        server: server.name,
        error: redactSecretValues(
          error instanceof Error ? error.message : String(error),
          secretValues,
        ),
        ...(tail ? { stderr: tail } : {}),
      });
      return [];
    }
  };

  const list = () => {
    if (closed) return Promise.resolve([]);
    specs ??= Promise.all(config.servers.map(loadServer)).then((all) =>
      all.flat(),
    );
    return specs;
  };

  const invoke = async (
    call: ConnectorToolCall,
  ): Promise<ConnectorToolResult> => {
    let conn = connections.get(call.connectionId);
    if (!conn || !Object.hasOwn(conn.server.tools, call.tool)) {
      throw new Error(`MCP tool ${call.tool} is not available to this run`);
    }
    if (closed) {
      throw new Error(`MCP server ${conn.server.name} is no longer connected`);
    }
    if (!conn.mcp.alive) {
      // Checked first: a cancelled call must not start a reconnect it won't wait for.
      call.abortSignal?.throwIfAborted();
      try {
        conn = await untilAborted(reconnect(conn), call.abortSignal);
      } catch (error) {
        if (call.abortSignal?.aborted) throw error;
        // The error may quote the server; once closing, report only that.
        if (closed) {
          throw new Error(
            `MCP server ${conn.server.name} is no longer connected`,
          );
        }
        return errorResult(error);
      }
    }
    let result: CallResult;
    try {
      result = await conn.mcp.client.callTool(
        {
          name: call.tool,
          arguments: (call.input ?? {}) as Record<string, unknown>,
        },
        undefined,
        { timeout: callTimeoutMs, signal: call.abortSignal },
      );
    } catch (error) {
      if (call.abortSignal?.aborted) throw error;
      return errorResult(error);
    }
    return toConnectorResult(result);
  };

  /** One fresh connection for a server that went away; shared by concurrent calls. */
  const reconnect = (dead: Connection): Promise<Connection> => {
    const { server } = dead;
    let pending = reconnecting.get(server.name);
    if (!pending) {
      pending = (async () => {
        await release(dead);
        // close() may have listed the open connections while this waited.
        if (closed) {
          throw new Error(`MCP server ${server.name} is no longer connected`);
        }
        const fresh = openConnection(server);
        opened.add(fresh);
        try {
          // A replacement validates output like the first connection did.
          await start(fresh);
        } catch (error) {
          await release(fresh);
          throw new Error(
            `MCP server ${server.name} disconnected and could not reconnect: ${error instanceof Error ? error.message : String(error)}`,
          );
        }
        if (closed) {
          await release(fresh);
          throw new Error(`MCP server ${server.name} is no longer connected`);
        }
        connections.set(server.name, fresh);
        return fresh;
      })().finally(() => reconnecting.delete(server.name));
      // Callers that stopped waiting leave it unobserved; a failure must not
      // reach the process's unhandled-rejection handler.
      pending.catch(() => {});
      reconnecting.set(server.name, pending);
    }
    return pending;
  };

  // Every caller waits for the same cleanup, so a signal arriving mid-close
  // can't exit before the HTTP sessions end.
  let closing: Promise<void> | undefined;
  const onAbort = () => void close();
  const close = () => {
    closing ??= (async () => {
      closed = true;
      options.abortSignal?.removeEventListener("abort", onAbort);
      connections.clear();
      await Promise.all([...opened].map(release));
    })();
    return closing;
  };

  if (options.abortSignal?.aborted) void close();
  else options.abortSignal?.addEventListener("abort", onAbort, { once: true });

  return { list, invoke, close, secretValues };
}

/**
 * Every server's configured header and `env` values, each also as it appears
 * inside a JSON string. Values shorter than {@link MIN_SECRET_LENGTH} are left
 * out so they can't mask unrelated text.
 */
function mcpSecretValues(servers: readonly McpServerConfig[]): string[] {
  const values = servers.flatMap((server) =>
    Object.values(server.transport === "http" ? server.headers : server.env),
  );
  return [
    ...new Set(
      values
        .filter((value) => value.length >= MIN_SECRET_LENGTH)
        .flatMap((value) => [value, JSON.stringify(value).slice(1, -1)]),
    ),
  ];
}

type OfferedTool = Awaited<ReturnType<Client["listTools"]>>["tools"][number];

async function listAllTools(client: Client): Promise<OfferedTool[]> {
  const tools: OfferedTool[] = [];
  let cursor: string | undefined;
  for (let page = 0; page < MAX_TOOL_PAGES; page++) {
    const result = await client.listTools(cursor ? { cursor } : undefined);
    tools.push(...result.tools);
    cursor = result.nextCursor;
    if (!cursor) break;
  }
  // Each listTools() replaces the SDK's output-schema validators with its own
  // page's; cache every page's tools so none is left unvalidated.
  (
    client as unknown as { cacheToolMetadata(tools: OfferedTool[]): void }
  ).cacheToolMetadata(tools);
  return tools;
}

function allowlistedSpecs(
  server: McpServerConfig,
  offered: readonly OfferedTool[],
): ConnectorToolSpec[] {
  const byName = new Map(offered.map((tool) => [tool.name, tool]));
  const specs: ConnectorToolSpec[] = [];
  for (const name of Object.keys(server.tools).sort()) {
    const policy = server.tools[name]!;
    const tool = byName.get(name);
    if (!tool) {
      log.warn("Allowlisted MCP tool is not offered by its server", {
        server: server.name,
        tool: name,
      });
      continue;
    }
    const hints = tool.annotations;
    if (
      policy.readOnly &&
      (hints?.readOnlyHint === false || hints?.destructiveHint === true)
    ) {
      log.warn(
        "MCP tool is marked read-only in the config, but its server says it can change data",
        { server: server.name, tool: name },
      );
    }
    specs.push({
      connector: mcpConnectorKey(server.name),
      connectionId: server.name,
      name,
      description: tool.description ?? "",
      inputSchema: tool.inputSchema as Record<string, unknown>,
      readOnly: policy.readOnly,
    });
  }
  return specs;
}

type CallResult = Awaited<ReturnType<Client["callTool"]>>;

/** Returned, not thrown, so the remote's text is framed, capped and redacted like any result. */
function errorResult(error: unknown): ConnectorToolResult {
  return {
    output: error instanceof Error ? error.message : String(error),
    isError: true,
  };
}
type ContentItem = { type: string; [key: string]: unknown };

function toConnectorResult(result: CallResult): ConnectorToolResult {
  const isError = result.isError === true ? { isError: true } : {};
  if ("toolResult" in result) return { output: result.toolResult, ...isError };
  if (result.structuredContent !== undefined) {
    return { output: result.structuredContent, ...isError };
  }
  const content = ((result.content ?? []) as ContentItem[]).filter(
    isForAssistant,
  );
  const output = content.every((item) => item.type === "text")
    ? content.map((item) => item.text).join("\n\n")
    : content.map(describeContent);
  return { output, ...isError };
}

/** MCP marks content meant only for the user with an audience that leaves out "assistant". */
function isForAssistant(item: ContentItem): boolean {
  const audience = (item.annotations as { audience?: unknown } | undefined)
    ?.audience;
  return !Array.isArray(audience) || audience.includes("assistant");
}

function describeContent(item: ContentItem): unknown {
  switch (item.type) {
    case "text":
      return item.text;
    case "resource": {
      const resource = item.resource as { uri?: string; text?: string };
      return { type: "resource", uri: resource.uri, text: resource.text };
    }
    case "resource_link":
      return { type: "resource_link", uri: item.uri, name: item.name };
    default:
      return {
        type: item.type,
        mimeType: item.mimeType,
        note: "binary content omitted",
      };
  }
}

/** `promise`, or a rejection as soon as `signal` aborts; the work itself goes on. */
function untilAborted<T>(
  promise: Promise<T>,
  signal: AbortSignal | undefined,
): Promise<T> {
  if (!signal) return promise;
  if (signal.aborted) return Promise.reject(signal.reason);
  let onAbort: (() => void) | undefined;
  const aborted = new Promise<never>((_, reject) => {
    onAbort = () => reject(signal.reason);
    signal.addEventListener("abort", onAbort, { once: true });
  });
  return Promise.race([promise, aborted]).finally(() =>
    signal.removeEventListener("abort", onAbort!),
  );
}
