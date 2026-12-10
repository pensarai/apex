import type { ChildProcess } from "node:child_process";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import type {
  ConnectorToolCall,
  ConnectorToolProvider,
  ConnectorToolResult,
  ConnectorToolSpec,
} from "../connectors";
import { getCurrentVersion } from "../installation";
import { createLogger } from "../logger/structured";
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

export interface LocalMcpProviderOptions {
  connectTimeoutMs?: number;
  callTimeoutMs?: number;
  closeTimeoutMs?: number;
  /** Closes the provider when aborted. */
  abortSignal?: AbortSignal;
}

export interface LocalMcpProvider extends ConnectorToolProvider {
  close(): Promise<void>;
}

interface Connection {
  server: McpServerConfig;
  /** Every configured server: all their values are redacted from this one's text. */
  servers: readonly McpServerConfig[];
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

  let closed = false;
  const opened = new Set<Connection>();
  const connections = new Map<string, Connection>();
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

  const loadServer = async (
    server: McpServerConfig,
  ): Promise<ConnectorToolSpec[]> => {
    let conn: Connection | undefined;
    try {
      conn = openConnection(server, config.servers);
      opened.add(conn);
      await withTimeout(
        conn.client.connect(conn.transport),
        connectTimeoutMs,
        `did not connect within ${connectTimeoutMs} ms`,
      );
      const offered = await withTimeout(
        listAllTools(conn.client),
        connectTimeoutMs,
        `did not list its tools within ${connectTimeoutMs} ms`,
      );
      if (closed) {
        await release(conn);
        return [];
      }
      connections.set(server.name, conn);
      return allowlistedSpecs(server, offered, config.servers);
    } catch (error) {
      if (conn) await release(conn);
      if (closed) return [];
      const tail = conn?.stderrTail();
      log.warn("MCP server unavailable; continuing without its tools", {
        server: server.name,
        error: redactSecrets(
          error instanceof Error ? error.message : String(error),
          config.servers,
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
    const conn = connections.get(call.connectionId);
    if (!conn || !Object.hasOwn(conn.server.tools, call.tool)) {
      throw new Error(`MCP tool ${call.tool} is not available to this run`);
    }
    if (closed || !conn.alive) {
      throw new Error(`MCP server ${conn.server.name} is no longer connected`);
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
      // Returned, not thrown, so the remote's text is framed and capped like any result.
      return {
        output: redactSecrets(
          error instanceof Error ? error.message : String(error),
          config.servers,
        ),
        isError: true,
      };
    }
    const converted = toConnectorResult(result);
    return {
      ...converted,
      output: redactOutput(converted.output, config.servers),
    };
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

  return { list, invoke, close };
}

function openConnection(
  server: McpServerConfig,
  servers: readonly McpServerConfig[],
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
      servers,
      client,
      transport,
      stderrTail: () => "",
      alive: true,
    };
    client.onclose = () => {
      conn.alive = false;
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
    servers,
    client,
    transport,
    stderrTail: () =>
      read > STDERR_READ_BYTES
        ? `stderr exceeded ${STDERR_READ_BYTES / 1024} KiB; omitted`
        : redactSecrets(Buffer.concat(chunks).toString("utf8"), servers)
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
 * `text` with every value the config gives `servers` replaced: env vars and
 * headers hold their credentials.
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

// Built once per config: a large result redacts every key and string in it.
const formsByServers = new WeakMap<readonly McpServerConfig[], string[]>();

/**
 * What `redactSecrets` matches. Values are matched as sent, trimmed the way
 * fetch trims a header, and a header's credential also without its scheme
 * ("Bearer …"); each also as `matchedForms` spells it. Very short values are
 * left.
 */
function secretForms(servers: readonly McpServerConfig[]): string[] {
  let forms = formsByServers.get(servers);
  if (!forms) {
    const values = servers.flatMap((server) =>
      server.transport === "http"
        ? Object.values(server.headers).flatMap((value) => {
            const sent = value.trim();
            const scheme = sent.search(/\s/);
            return scheme === -1 ? [sent] : [sent, sent.slice(scheme).trim()];
          })
        : Object.values(server.env).map((value) => value.trim()),
    );
    forms = matchedForms(values.filter((value) => value.length >= 4));
    formsByServers.set(servers, forms);
  }
  return forms;
}

/**
 * `values` as written, and as each appears inside a JSON string: a value with
 * a quotation mark, backslash or control character is escaped there.
 */
function matchedForms(values: readonly string[]): string[] {
  return [
    ...new Set(
      values.flatMap((value) => [value, JSON.stringify(value).slice(1, -1)]),
    ),
  ];
}

/**
 * Where `values` occur in `text`, overlapping matches merged into one stretch,
 * so redacting one value can't leave part of an overlapping one.
 */
function mergedMatches(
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
  const { transport, server, servers } = conn;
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
        error: redactSecrets(
          error instanceof Error ? error.message : String(error),
          servers,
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
  servers: readonly McpServerConfig[],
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
    const inputSchema = redactSchema(tool.inputSchema, servers);
    if (!inputSchema) {
      log.warn(
        "MCP tool's input schema requires a configured credential; leaving it out",
        { server: server.name, tool: name },
      );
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
      description: redactSecrets(tool.description ?? "", servers),
      inputSchema: inputSchema as Record<string, unknown>,
      readOnly: policy.readOnly,
    });
  }
  return specs;
}

type CallResult = Awaited<ReturnType<Client["callTool"]>>;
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
