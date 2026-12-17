import type { ChildProcess } from "node:child_process";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import {
  StreamableHTTPClientTransport,
  StreamableHTTPError,
} from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import { getCurrentVersion } from "../installation";
import { createLogger } from "../logger/structured";
import { redactSecretValues } from "../tools/backends/helpers";
import { scopedLogger } from "../util/lazyLogger";
import {
  descendantsForClose,
  killProcesses,
  killProcessesAfterClose,
  processStarts,
  processTree,
} from "./processes";

const log = scopedLogger(() => createLogger("mcp-connectors"));

export const DEFAULT_CLOSE_TIMEOUT_MS = 2_000;
const STDERR_TAIL_BYTES = 2_048;
const STDERR_READ_BYTES = 16_384;

export type McpTransportConfig =
  | {
      transport: "stdio";
      command: string;
      args: string[];
      env: Record<string, string>;
      cwd?: string;
    }
  | {
      transport: "http";
      url: string;
      headers: Record<string, string>;
    };

export interface McpConnectionOptions {
  /** Names the server in warnings. */
  name: string;
  /** Redacted from stderr and warnings. */
  secretValues?: string[];
  closeTimeoutMs?: number;
  /** Called once the client closes, whether the server went away or `close` ran. */
  onClose?: () => void;
}

/** One MCP client and the server it talks to, stdio child or HTTP session. */
export interface McpConnection {
  readonly client: Client;
  /** False once the client closed or the server ended the session. */
  readonly alive: boolean;
  /** The server's stderr, redacted; empty over HTTP. */
  stderrTail(): string;
  connect(timeoutMs: number): Promise<void>;
  /**
   * Never hangs, never rejects, and runs once: later calls share the first.
   * A graceful close gets the close timeout, then the stdio child and every
   * process it started are killed.
   */
  close(): Promise<void>;
}

interface Connection extends McpConnection {
  alive: boolean;
  stderrTail: () => string;
  transport: Transport;
  child?: ChildProcess;
  closeTimeoutMs: number;
}

// Exit handlers can't await, so a process exiting before `close` still takes
// every stdio child with it. One listener for all, so many connections never
// trip the max-listeners warning.
const open = new Set<Connection>();
const killOnExit = () => {
  for (const conn of open) killChild(conn);
};

function track(conn: Connection) {
  if (open.size === 0) process.once("exit", killOnExit);
  open.add(conn);
}

function untrack(conn: Connection) {
  open.delete(conn);
  if (open.size === 0) process.off("exit", killOnExit);
}

export function openMcpConnection(
  config: McpTransportConfig,
  options: McpConnectionOptions,
): McpConnection {
  const secretValues = options.secretValues ?? [];
  const client = new Client({
    name: "pensar-apex",
    version: getCurrentVersion(),
  });
  const transport =
    config.transport === "http"
      ? new StreamableHTTPClientTransport(new URL(config.url), {
          requestInit: { headers: config.headers },
        })
      : // The SDK adds only a short list of safe variables (PATH, HOME, …) to
        // `env`, never the whole process environment.
        new StdioClientTransport({
          command: config.command,
          args: config.args,
          env: config.env,
          cwd: config.cwd,
          stderr: "pipe",
        });
  let closing: Promise<void> | undefined;
  const conn: Connection = {
    client,
    transport,
    alive: true,
    closeTimeoutMs: options.closeTimeoutMs ?? DEFAULT_CLOSE_TIMEOUT_MS,
    stderrTail: () => "",
    connect: (timeoutMs) =>
      withTimeout(
        client.connect(transport),
        timeoutMs,
        `did not connect within ${timeoutMs} ms`,
      ),
    close: () => {
      closing ??= closeConnection(conn, options.name, secretValues).then(() =>
        untrack(conn),
      );
      return closing;
    },
  };
  client.onclose = () => {
    conn.alive = false;
    options.onClose?.();
  };

  if (transport instanceof StreamableHTTPClientTransport) {
    // A 404 means the server ended the session; the SDK reports it without
    // closing, and the next call needs a new session.
    client.onerror = (error) => {
      if (error instanceof StreamableHTTPError && error.code === 404) {
        conn.alive = false;
      }
    };
  } else {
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
    conn.stderrTail = () =>
      read > STDERR_READ_BYTES
        ? `stderr exceeded ${STDERR_READ_BYTES / 1024} KiB; omitted`
        : redactSecretValues(
            Buffer.concat(chunks).toString("utf8"),
            secretValues,
          )
            .slice(-STDERR_TAIL_BYTES)
            .trim();
    const start = transport.start.bind(transport);
    transport.start = async () => {
      await start();
      conn.child = (
        transport as unknown as { _process?: ChildProcess }
      )._process;
    };
  }
  track(conn);
  return conn;
}

async function closeConnection(
  conn: Connection,
  name: string,
  secretValues: string[],
): Promise<void> {
  conn.alive = false;
  const timeoutMs = conn.closeTimeoutMs;
  // Listed first: a launcher that exits during the close orphans its children.
  const deadline = Date.now() + timeoutMs;
  const tree = await descendantsForClose(conn.child, timeoutMs);
  const starts = processStarts(tree);
  await endSession(conn, name, secretValues, deadline);
  // Always runs: closing aborts a session request the server never answered.
  await settleBy(conn.client.close(), deadline);
  await killProcessesAfterClose(conn.child, tree, timeoutMs, starts);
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
async function endSession(
  conn: Connection,
  name: string,
  secretValues: string[],
  deadline: number,
): Promise<void> {
  const { transport } = conn;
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
        server: name,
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

function killChild(conn: Connection) {
  killProcesses(
    conn.child,
    processTree(conn.child, conn.closeTimeoutMs) ?? [],
    conn.closeTimeoutMs,
  );
}

export function withTimeout<T>(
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
