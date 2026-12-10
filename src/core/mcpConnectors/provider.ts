import type { ChildProcess } from "node:child_process";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import {
  StreamableHTTPClientTransport,
  StreamableHTTPError,
} from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import type {
  ConnectorToolCall,
  ConnectorToolProvider,
  ConnectorToolResult,
  ConnectorToolSpec,
} from "../connectors";
import { getCurrentVersion } from "../installation";
import { createLogger } from "../logger/structured";
import { redactSecretValues } from "../tools/backends/helpers";
import { scopedLogger } from "../util/lazyLogger";
import {
  type McpConfig,
  type McpServerConfig,
  mcpConnectorKey,
} from "./config";
import {
  descendantsForClose,
  killProcesses,
  killProcessesAfterClose,
  processTree,
} from "./processes";

const log = scopedLogger(() => createLogger("mcp-connectors"));

export const DEFAULT_CONNECT_TIMEOUT_MS = 30_000;
export const DEFAULT_CALL_TIMEOUT_MS = 120_000;
export const DEFAULT_CLOSE_TIMEOUT_MS = 2_000;
const MAX_TOOL_PAGES = 20;
const STDERR_TAIL_BYTES = 2_048;
const STDERR_READ_BYTES = 16_384;
/** GitLab's minimum for a masked variable. */
const MIN_SECRET_LENGTH = 8;

export interface LocalMcpProviderOptions {
  connectTimeoutMs?: number;
  callTimeoutMs?: number;
  closeTimeoutMs?: number;
  /** Closes the provider when aborted. */
  abortSignal?: AbortSignal;
  /**
   * Loads only the tools marked read-only, from the servers that keep one.
   * Every configured server's values are still redacted.
   */
  readOnlyOnly?: boolean;
}

export interface LocalMcpProvider extends ConnectorToolProvider {
  secretValues: string[];
  close(): Promise<void>;
}

interface Connection {
  server: McpServerConfig;
  /** Every configured server's values, redacted from this one's warnings. */
  secretValues: string[];
  client: Client;
  transport: Transport;
  child?: ChildProcess;
  stderrTail: () => string;
  alive: boolean;
  released?: Promise<void>;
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

  // Once per connection: a shutdown during a failed start's cleanup waits on
  // it instead of ending the HTTP session a second time. A close that fails
  // leaves the connection to the exit handler.
  const release = (conn: Connection) => {
    conn.released ??= closeConnection(conn, closeTimeoutMs).then(() => {
      opened.delete(conn);
    });
    return conn.released;
  };

  /** Connects, then lists the tools, which also loads their output validators. */
  const start = async (conn: Connection): Promise<OfferedTool[]> => {
    await withTimeout(
      conn.client.connect(conn.transport),
      connectTimeoutMs,
      `did not connect within ${connectTimeoutMs} ms`,
    );
    return withTimeout(
      listAllTools(conn.client),
      connectTimeoutMs,
      `did not list its tools within ${connectTimeoutMs} ms`,
    );
  };

  const loadServer = async (
    server: McpServerConfig,
  ): Promise<ConnectorToolSpec[]> => {
    let conn: Connection | undefined;
    try {
      conn = openConnection(server, secretValues);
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
      const tail = conn?.stderrTail();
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
    specs ??= Promise.all(
      (options.readOnlyOnly
        ? readOnlyServers(config.servers)
        : config.servers
      ).map(loadServer),
    ).then((all) => all.flat());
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
    if (!conn.alive) {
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
        return errorResult(error, config.servers);
      }
    }
    let result: CallResult;
    try {
      result = await conn.client.callTool(
        {
          name: call.tool,
          arguments: (call.input ?? {}) as Record<string, unknown>,
        },
        undefined,
        { timeout: callTimeoutMs, signal: call.abortSignal },
      );
    } catch (error) {
      if (call.abortSignal?.aborted) throw error;
      return errorResult(error, config.servers);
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
        const fresh = openConnection(server, config.servers);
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

  // Exit handlers can't await, so a process exiting before `close` still
  // takes every stdio child with it.
  const killOnExit = () => {
    for (const conn of opened) killChild(conn, closeTimeoutMs);
  };
  process.once("exit", killOnExit);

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
      process.off("exit", killOnExit);
    })();
    return closing;
  };

  if (options.abortSignal?.aborted) void close();
  else options.abortSignal?.addEventListener("abort", onAbort, { once: true });

  return { list, invoke, close, secretValues };
}

/** `servers` with only their read-only tools, and only those that keep one. */
function readOnlyServers(
  servers: readonly McpServerConfig[],
): McpServerConfig[] {
  return servers.flatMap((server) => {
    const tools = Object.fromEntries(
      Object.entries(server.tools).filter(([, policy]) => policy.readOnly),
    );
    return Object.keys(tools).length > 0 ? [{ ...server, tools }] : [];
  });
}

function openConnection(
  server: McpServerConfig,
  secretValues: string[],
): Connection {
  const client = new Client({
    name: "pensar-apex",
    version: getCurrentVersion(),
  });
  if (server.transport === "http") {
    const transport = new StreamableHTTPClientTransport(new URL(server.url), {
      requestInit: { headers: server.headers },
    });
    const conn: Connection = {
      server,
      secretValues,
      client,
      transport,
      stderrTail: () => "",
      alive: true,
    };
    client.onclose = () => {
      conn.alive = false;
    };
    // A 404 means the server ended the session; the SDK reports it without
    // closing, and the next call needs a new session.
    client.onerror = (error) => {
      if (error instanceof StreamableHTTPError && error.code === 404) {
        conn.alive = false;
      }
    };
    return conn;
  }

  // The SDK adds only a short list of safe variables (PATH, HOME, …) to `env`,
  // never the whole process environment.
  const transport = new StdioClientTransport({
    command: server.command,
    args: server.args,
    env: server.env,
    cwd: server.cwd,
    stderr: "pipe",
  });
  // Drained so a chatty server can't fill the pipe and stall; kept whole for
  // the warning, which redacts it once. Past the limit none of it is kept: a
  // cut could split a configured value out of redaction.
  const chunks: Buffer[] = [];
  let read = 0;
  transport.stderr?.on("data", (chunk: Buffer) => {
    read += chunk.length;
    if (read > STDERR_READ_BYTES) chunks.length = 0;
    else chunks.push(chunk);
  });
  const conn: Connection = {
    server,
    secretValues,
    client,
    transport,
    stderrTail: () =>
      read > STDERR_READ_BYTES
        ? `stderr exceeded ${STDERR_READ_BYTES / 1024} KiB; omitted`
        : redactSecretValues(
            Buffer.concat(chunks).toString("utf8"),
            secretValues,
          )
            .slice(-STDERR_TAIL_BYTES)
            .trim(),
    alive: true,
  };
  const start = transport.start.bind(transport);
  transport.start = async () => {
    await start();
    conn.child = (transport as unknown as { _process?: ChildProcess })._process;
  };
  client.onclose = () => {
    conn.alive = false;
  };
  return conn;
}

/**
 * Every server's configured header and `env` values, each also as it appears
 * inside a JSON string. Values shorter than {@link MIN_SECRET_LENGTH} are left
 * out so they can't mask unrelated text.
 */
function redactSecrets(
  text: string,
  servers: readonly McpServerConfig[],
): string {
  let out = "";
  let at = 0;
  for (const [start, stop] of mergedMatches(text, secretForms(servers))) {
    out += `${text.slice(at, start)}[redacted]`;
    at = stop;
  }
  return out + text.slice(at);
}

/**
 * Where `values` occur in `text`, overlapping matches merged into one stretch,
 * so redacting one value can't leave part of an overlapping one.
 */
export function mergedMatches(
  text: string,
  values: readonly string[],
): [number, number][] {
  const found: [number, number][] = [];
  for (const value of values) {
    for (
      let at = text.indexOf(value);
      at !== -1;
      at = text.indexOf(value, at + 1)
    ) {
      found.push([at, at + value.length]);
    }
  }
  found.sort((a, b) => a[0] - b[0]);
  const merged: [number, number][] = [];
  for (const [start, stop] of found) {
    const last = merged.at(-1);
    if (last && start < last[1]) last[1] = Math.max(last[1], stop);
    else merged.push([start, stop]);
  }
  return merged;
}

// Built once per config: a large result redacts every key and string in it.
const formsByServers = new WeakMap<readonly McpServerConfig[], string[]>();

/** What `redactSecrets` matches: `configuredValues`, each as `matchedForms` spells it. */
function secretForms(servers: readonly McpServerConfig[]): string[] {
  let forms = formsByServers.get(servers);
  if (!forms) {
    forms = matchedForms(configuredValues(servers));
    formsByServers.set(servers, forms);
  }
  return forms;
}

/**
 * `values` as written, and as each appears inside a JSON string: a value with
 * a quotation mark, backslash or control character is escaped there.
 */
export function matchedForms(values: readonly string[]): string[] {
  return [
    ...new Set(
      values
        .filter((value) => value.length >= MIN_SECRET_LENGTH)
        .flatMap((value) => [value, JSON.stringify(value).slice(1, -1)]),
    ),
  ];
}

/**
 * The header and env values the config gives `servers`, longest first.
 * Values are matched as sent, trimmed the way fetch trims a header, and a
 * header's credential also without its scheme ("Bearer …"). Very short values
 * are left.
 */
export function configuredValues(
  servers: readonly McpServerConfig[],
): string[] {
  return servers
    .flatMap((server) =>
      server.transport === "http"
        ? Object.values(server.headers).flatMap((value) => {
            const sent = value.trim();
            const scheme = sent.search(/\s/);
            return scheme === -1 ? [sent] : [sent, sent.slice(scheme).trim()];
          })
        : Object.values(server.env).map((value) => value.trim()),
    )
    .filter((value) => value.length >= 4)
    .sort((a, b) => b.length - a.length);
}

/**
 * `redactSecrets` applied to every string and number in a tool result, keys
 * included. An object whose keys redact alike becomes a list of `[key, value]`
 * pairs.
 */
function redactOutput(
  value: unknown,
  servers: readonly McpServerConfig[],
): unknown {
  if (typeof value === "string") return redactSecrets(value, servers);
  if (typeof value === "number") {
    const text = String(value);
    const redacted = redactSecrets(text, servers);
    return redacted === text ? value : redacted;
  }
  if (Array.isArray(value)) return value.map((v) => redactOutput(v, servers));
  if (value && typeof value === "object") {
    const entries = Object.entries(value).map(
      ([key, v]) =>
        [redactSecrets(key, servers), redactOutput(v, servers)] as const,
    );
    // Two keys can redact to one name: keep both as pairs rather than drop one.
    const names = new Set(entries.map(([key]) => key));
    return names.size < entries.length ? entries : Object.fromEntries(entries);
  }
  return value;
}

// Free text for the model; the server never validates against it.
const SCHEMA_ANNOTATIONS = new Set(["description", "title", "$comment"]);
// Keywords whose value maps names (which the model sends back) to schemas.
const SCHEMA_MAPS = new Set([
  "properties",
  "patternProperties",
  "dependentSchemas",
  "$defs",
  "definitions",
]);
// Keywords whose value is a schema, or a list of schemas.
const SUBSCHEMAS = new Set([
  "items",
  "prefixItems",
  "additionalItems",
  "additionalProperties",
  "unevaluatedItems",
  "unevaluatedProperties",
  "propertyNames",
  "contains",
  "not",
  "if",
  "then",
  "else",
  "allOf",
  "anyOf",
  "oneOf",
]);

/**
 * `schema` with credentials redacted from its annotations, or undefined when
 * one is anywhere else: a property name, or literal data such as an enum,
 * const, default or pattern, at any depth. Literal data is never rewritten:
 * that would advertise a contract the server rejects.
 */
function redactSchema(
  schema: unknown,
  servers: readonly McpServerConfig[],
): unknown | undefined {
  let usesCredential = false;
  const literal = (value: unknown): void => {
    if (typeof value === "string" || typeof value === "number") {
      const text = String(value);
      if (redactSecrets(text, servers) !== text) usesCredential = true;
    } else if (Array.isArray(value)) {
      value.forEach(literal);
    } else if (value && typeof value === "object") {
      for (const [key, inner] of Object.entries(value)) {
        literal(key);
        literal(inner);
      }
    }
  };
  const walk = (value: unknown): unknown => {
    if (Array.isArray(value)) return value.map(walk);
    if (!value || typeof value !== "object") {
      literal(value);
      return value;
    }
    return Object.fromEntries(
      Object.entries(value).map(([key, inner]) => {
        literal(key);
        if (SCHEMA_ANNOTATIONS.has(key)) {
          return [key, redactOutput(inner, servers)];
        }
        if (SCHEMA_MAPS.has(key) && inner && typeof inner === "object") {
          return [
            key,
            Object.fromEntries(
              Object.entries(inner).map(([name, sub]) => {
                literal(name);
                return [name, walk(sub)];
              }),
            ),
          ];
        }
        if (SUBSCHEMAS.has(key)) return [key, walk(inner)];
        literal(inner);
        return [key, inner];
      }),
    );
  };
  const redacted = walk(schema);
  return usesCredential ? undefined : redacted;
}

/**
 * Never hangs: a graceful close gets `timeoutMs`, then the stdio child and
 * every process it started (a launcher such as `npx` runs the server as its
 * own child) are killed with SIGKILL.
 */
async function closeConnection(
  conn: Connection,
  timeoutMs: number,
): Promise<void> {
  conn.alive = false;
  // Listed first: a launcher that exits during the close orphans its children.
  const deadline = Date.now() + timeoutMs;
  const tree = await descendantsForClose(conn.child, timeoutMs);
  await endSession(conn, deadline);
  // Always runs: closing aborts a session request the server never answered.
  await settleBy(conn.client.close(), deadline);
  await killProcessesAfterClose(conn.child, tree, timeoutMs);
}

/** Waits for `promise` until `deadline` at the latest, ignoring how it settles. */
async function settleBy(promise: Promise<unknown>, deadline: number) {
  let timer: ReturnType<typeof setTimeout> | undefined;
  await Promise.race([
    promise.catch(() => {}),
    new Promise<void>((resolve) => {
      timer = setTimeout(resolve, Math.max(0, deadline - Date.now()));
      timer.unref?.();
    }),
  ]);
  clearTimeout(timer);
}

/** Tells a stateful HTTP server the session is over; `close` alone doesn't. */
async function endSession(conn: Connection, deadline: number): Promise<void> {
  const { transport, server, secretValues } = conn;
  if (!(transport instanceof StreamableHTTPClientTransport)) return;
  if (!transport.sessionId) return;
  // A failed initialize has already closed the transport, which aborts its
  // requests; the DELETE needs a live signal of its own.
  const sdk = transport as unknown as { _abortController?: AbortController };
  if (sdk._abortController?.signal.aborted) {
    sdk._abortController = new AbortController();
  }
  const requests = sdk._abortController;
  await settleBy(
    transport.terminateSession().catch((error: unknown) => {
      log.warn("MCP server's HTTP session could not be ended", {
        server: server.name,
        error: redactSecretValues(
          error instanceof Error ? error.message : String(error),
          secretValues,
        ),
      });
    }),
    deadline,
  );
  // After a failed initialize the SDK has detached the transport, so
  // `client.close()` never reaches it: stop a stalled DELETE here.
  requests?.abort();
}

function killChild(conn: Connection, timeoutMs: number) {
  killProcesses(
    conn.child,
    processTree(conn.child, timeoutMs) ?? [],
    timeoutMs,
  );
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

/** Returned, not thrown, so the remote's text is framed and capped like any result. */
function errorResult(
  error: unknown,
  servers: readonly McpServerConfig[],
): ConnectorToolResult {
  return {
    output: redactSecrets(
      error instanceof Error ? error.message : String(error),
      servers,
    ),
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

function withTimeout<T>(
  promise: Promise<T>,
  ms: number,
  message: string,
): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(message)), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}
