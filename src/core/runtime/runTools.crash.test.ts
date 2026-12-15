/**
 * Component crash acceptance for the tool journal: real SQLite, real
 * subprocess SIGKILL, real loopback HTTP target. Not public resume —
 * only that committed journal rows survive and drive reuse/refusal.
 */
import { type ChildProcess, spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ToolSet } from "ai";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { wrapRecordedTools } from "../harness/recordedTools";
import {
  type ToolEffectReceipts,
  toolInputDigest,
  UnsettledToolOperationError,
} from "./runToolReconcile";
import { createRunToolRecorder } from "./runTools";
import { openSqliteRunStore } from "./sqliteRunStore";

type Store = Awaited<ReturnType<typeof openSqliteRunStore>>;

const RUN_ID = "run_tool_crash";
const TOOL_CALL_ID = "tc_http_1";

let tempDirs: string[] = [];
let children: ChildProcess[] = [];
let target: Server | undefined;
// The server is the only counter — every POST increments it exactly once.
let targetHits = 0;
let targetPort = 0;
// Receipts the synthetic service issues for writes it committed, keyed by
// the caller's idempotency key (the tool call id).
const serviceReceipts = new Map<string, { body: unknown }>();

function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function tempDb(): string {
  return join(tempDir("runtools-db-"), "runs.sqlite");
}

function specFixture(cwd: string) {
  return {
    schemaVersion: 1,
    configVersion: 1,
    runId: RUN_ID,
    prompt: "Request the target once and summarize the response.",
    target: `http://127.0.0.1:${targetPort}`,
    model: "claude-sonnet-5-5",
    activeTools: ["http_request"],
    environment: { kind: "local", cwd },
    scope: {
      version: 1,
      allowedHosts: ["127.0.0.1"],
      allowedPorts: [targetPort],
      strictScope: true,
      allowDestructiveActions: false,
      allowRateLimitTesting: false,
    },
    credentialRefs: [],
  };
}

async function withStore<T>(
  dbPath: string,
  fn: (store: Store) => Promise<T>,
): Promise<T> {
  const store = await openSqliteRunStore(dbPath);
  try {
    return await fn(store);
  } finally {
    store.close();
  }
}

/** Parent-side duplicate probe: a plain http_request the wrapper gates. */
function probeHttpTool(): ToolSet {
  return {
    http_request: {
      execute: async () => {
        const res = await fetch(`http://127.0.0.1:${targetPort}/probe`, {
          method: "POST",
        });
        return { status: res.status, from: "probe" };
      },
    },
  } as unknown as ToolSet;
}

function wrappedProbe(store: Store, attemptId: string): ToolSet {
  const rec = createRunToolRecorder({
    runId: RUN_ID,
    executionAttemptId: attemptId,
    store,
    collectEvidence: async () => ({
      rootPath: tempDir("runtools-session-"),
      files: [],
    }),
  });
  return wrapRecordedTools(probeHttpTool(), rec);
}

/** Host adapter: resolves a journal operation to the service's receipt. */
function serviceReceiptLookup(store: Store): ToolEffectReceipts {
  return {
    lookup: async (runId, operationId) => {
      const op = (await store.listToolOperations(runId)).find(
        (candidate) => candidate.operationId === operationId,
      );
      const receipt = op && serviceReceipts.get(op.toolCallId);
      if (!op || !receipt) return null;
      return {
        operationId,
        toolCallId: op.toolCallId,
        inputDigest: toolInputDigest(op.toolName, receipt.body),
        output: { type: "json", value: { status: 200, from: "receipt" } },
      };
    },
  };
}

function wrappedProbeWithReceipts(store: Store, attemptId: string): ToolSet {
  const rec = createRunToolRecorder({
    runId: RUN_ID,
    executionAttemptId: attemptId,
    store,
    receipts: serviceReceiptLookup(store),
    collectEvidence: async () => ({
      rootPath: tempDir("runtools-session-"),
      files: [],
    }),
  });
  return wrapRecordedTools(probeHttpTool(), rec);
}

/** Invoke a wrapped tool's execute without fighting optional-typing. */
function invoke(
  tools: ToolSet,
  name: string,
  input: unknown,
  toolCallId: string,
): Promise<unknown> {
  const tool = tools[name] as {
    execute?: (i: never, o: never) => Promise<unknown> | unknown;
  };
  if (typeof tool?.execute !== "function") {
    throw new Error(`tool is not executable: ${name}`);
  }
  return Promise.resolve(tool.execute(input as never, { toolCallId } as never));
}

/**
 * Child source. Mid-flight: the tool fetches (target mutates), signals,
 * then stalls INSIDE execute — the wrapper never reaches settle.
 * Settled: the tool returns, the wrapper settles, then the child idles.
 */
function childSource(
  mode:
    | "before-dispatch"
    | "crash-mid-flight"
    | "receipt-then-crash"
    | "settle-then-crash",
): {
  source: string;
  sessionRoot: string;
} {
  const storeSource = join(import.meta.dirname, "sqliteRunStore.ts");
  const runToolsSource = join(import.meta.dirname, "runTools.ts");
  const recordedToolsSource = join(
    import.meta.dirname,
    "../harness/recordedTools.ts",
  );
  const cwd = tempDir("runtools-child-cwd-");
  const sessionRoot = tempDir("runtools-child-session-");
  const source = `
import { openSqliteRunStore } from ${JSON.stringify(storeSource)};
import { createRunToolRecorder } from ${JSON.stringify(runToolsSource)};
import { wrapRecordedTools } from ${JSON.stringify(recordedToolsSource)};

const [dbPath, mode, portText] = process.argv.slice(2);
const port = Number(portText);
const runId = ${JSON.stringify(RUN_ID)};

const store = await openSqliteRunStore(dbPath);
const admitted = await store.admit({
  schemaVersion: 1,
  configVersion: 1,
  runId,
  prompt: "Request the target once and summarize the response.",
  target: \`http://127.0.0.1:\${port}\`,
  model: "claude-sonnet-5-5",
  activeTools: ["http_request"],
  environment: { kind: "local", cwd: ${JSON.stringify(cwd)} },
  scope: {
    version: 1,
    allowedHosts: ["127.0.0.1"],
    allowedPorts: [port],
    strictScope: true,
    allowDestructiveActions: false,
    allowRateLimitTesting: false,
  },
  credentialRefs: [],
});
const attemptId = admitted.record.attemptId;
await store.transition(runId, attemptId, "running");
await store.initializeToolJournal(runId, attemptId);
await store.commitContext(runId, attemptId, 0, {
  kind: "replace",
  messages: [{ role: "user", content: "fetch the target" }],
  system: "system prompt",
});

const recorder = createRunToolRecorder({
  runId,
  executionAttemptId: attemptId,
  store,
  collectEvidence: async () => ({
    rootPath: ${JSON.stringify(sessionRoot)},
    files: [],
  }),
});
const tools = wrapRecordedTools({
  http_request: {
    inputSchema: {},
    execute: async (input) => {
      if (mode === "before-dispatch") {
        console.log("BEFORE_DISPATCH");
        await new Promise(() => {});
      }
      const res = await fetch(\`http://127.0.0.1:\${port}/child\`, {
        method: "POST",
        body: JSON.stringify(input),
        headers:
          mode === "receipt-then-crash"
            ? { "x-idempotency-key": ${JSON.stringify(TOOL_CALL_ID)} }
            : {},
      });
      if (mode === "crash-mid-flight" || mode === "receipt-then-crash") {
        // Target already mutated; stall before the wrapper can settle.
        console.log("IN_FLIGHT");
        await new Promise(() => {});
      }
      return { status: res.status, from: "child" };
    },
  },
}, recorder);

setInterval(() => {}, 1000);
const gate = await tools.http_request.execute(
  { url: \`http://127.0.0.1:\${port}/child\`, method: "POST" },
  { toolCallId: ${JSON.stringify(TOOL_CALL_ID)} },
);
console.log("SETTLED:" + JSON.stringify(gate));
`;
  return { source, sessionRoot };
}

/**
 * Observe the child marker or fail on exit; bound the wait on every path.
 */
function waitForMarker(child: ChildProcess, marker: RegExp): Promise<string> {
  return new Promise((resolve, reject) => {
    let stdout = "";
    let stderr = "";
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      fn();
    };
    child.stdout!.on("data", (c) => {
      stdout += c;
      const m = stdout.match(marker);
      if (m) finish(() => resolve(m[0]));
    });
    child.stderr!.on("data", (c) => (stderr += c));
    // A child that dies before signaling must fail the wait, not hang it.
    child.on("close", () =>
      finish(() =>
        reject(
          new Error(
            `child exited before marker.\nstdout=${stdout}\nstderr=${stderr}`,
          ),
        ),
      ),
    );
    child.on("error", (e) => finish(() => reject(e)));
    timer = setTimeout(
      () =>
        finish(() =>
          reject(
            new Error(
              `child produced no marker.\nstdout=${stdout}\nstderr=${stderr}`,
            ),
          ),
        ),
      30000,
    );
  });
}

async function killAndAwait(child: ChildProcess): Promise<void> {
  if (child.exitCode !== null || child.signalCode !== null) return;
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(
      () => reject(new Error("Child did not exit after SIGKILL")),
      5000,
    );
    child.once("close", () => {
      clearTimeout(timer);
      resolve();
    });
    child.kill("SIGKILL");
  });
}

beforeAll(async () => {
  tempDirs = [];
  children = [];
  targetHits = 0;
  target = createServer((req, res) => {
    if (req.method === "POST") {
      targetHits++;
      const key = req.headers["x-idempotency-key"];
      let body = "";
      req.on("data", (chunk) => (body += chunk));
      req.on("end", () => {
        if (typeof key === "string") {
          serviceReceipts.set(key, { body: JSON.parse(body) });
        }
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
      });
      return;
    }
    res.writeHead(204);
    res.end();
  });
  await new Promise<void>((resolve) => target!.listen(0, "127.0.0.1", resolve));
  targetPort = (target!.address() as { port: number }).port;
});

afterAll(async () => {
  for (const child of children) await killAndAwait(child);
  if (target) {
    await new Promise<void>((resolve) => {
      const timer = setTimeout(resolve, 5000);
      target!.close(() => {
        clearTimeout(timer);
        resolve();
      });
    });
  }
  for (const dir of tempDirs) rmSync(dir, { recursive: true, force: true });
});

describe("tool journal under subprocess SIGKILL", () => {
  it.each([
    { mode: "before-dispatch", marker: /^BEFORE_DISPATCH$/m, writes: 0 },
    { mode: "crash-mid-flight", marker: /^IN_FLIGHT$/m, writes: 1 },
  ] as const)("$mode: the unresolved write is not dispatched again", async ({
    mode,
    marker,
    writes,
  }) => {
    const dbPath = tempDb();
    const hitsBeforeChild = targetHits;
    const { source } = childSource(mode);
    const fixtureDir = tempDir("runtools-fixture-");
    const script = join(fixtureDir, "child.ts");
    writeFileSync(script, source);
    const child = spawn("bun", [script, dbPath, mode, String(targetPort)], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    children.push(child);

    expect(await waitForMarker(child, marker)).toMatch(marker);
    const hitsAfterChild = targetHits;
    expect(hitsAfterChild - hitsBeforeChild).toBe(writes);

    await killAndAwait(child);
    expect(child.signalCode).toBe("SIGKILL");

    await withStore(dbPath, async (store) => {
      expect((await store.get(RUN_ID))?.status).toBe("running");
      const ops = await store.listToolOperations(RUN_ID);
      expect(ops).toHaveLength(1);
      expect(ops[0]).toMatchObject({
        toolCallId: TOOL_CALL_ID,
        toolName: "http_request",
        policy: "external_effect",
        state: "started",
      });
      expect(ops[0].output).toBeUndefined();

      // A fresh recorder over the surviving journal refuses the duplicate,
      // even when it consults host receipts: the service issued none.
      const attemptId = (await store.get(RUN_ID))!.attemptId;
      const tools = wrappedProbeWithReceipts(store, attemptId);
      await expect(
        invoke(
          tools,
          "http_request",
          {
            url: `http://127.0.0.1:${targetPort}/child`,
            method: "POST",
          },
          TOOL_CALL_ID,
        ),
      ).rejects.toMatchObject({
        cause: expect.objectContaining({
          name: UnsettledToolOperationError.name,
          message: expect.stringContaining(
            "the journal cannot establish whether an external effect occurred",
          ),
        }),
      });
      // Refusal happened before the wrapped execute body ran: no probe
      // reached the server.
      expect(targetHits).toBe(hitsAfterChild);
    });
  });

  it("receipt-then-crash: the host receipt settles the write without repeating it", async () => {
    const dbPath = tempDb();
    const hitsBeforeChild = targetHits;
    const { source } = childSource("receipt-then-crash");
    const script = join(tempDir("runtools-fixture-"), "child.ts");
    writeFileSync(script, source);
    const child = spawn(
      "bun",
      [script, dbPath, "receipt-then-crash", String(targetPort)],
      { stdio: ["ignore", "pipe", "pipe"] },
    );
    children.push(child);

    await waitForMarker(child, /^IN_FLIGHT$/m);
    const hitsAfterChild = targetHits;
    expect(hitsAfterChild - hitsBeforeChild).toBe(1);
    await killAndAwait(child);

    await withStore(dbPath, async (store) => {
      const ops = await store.listToolOperations(RUN_ID);
      expect(ops).toHaveLength(1);
      expect(ops[0].state).toBe("started");
      const attemptId = (await store.get(RUN_ID))!.attemptId;
      const input = {
        url: `http://127.0.0.1:${targetPort}/child`,
        method: "POST",
      };

      // Without the host's receipts the effect stays uncertain and pauses.
      await expect(
        invoke(
          wrappedProbe(store, attemptId),
          "http_request",
          input,
          TOOL_CALL_ID,
        ),
      ).rejects.toMatchObject({
        cause: expect.objectContaining({
          name: UnsettledToolOperationError.name,
        }),
      });
      // With them, the committed write is adopted instead of repeated.
      expect(
        await invoke(
          wrappedProbeWithReceipts(store, attemptId),
          "http_request",
          input,
          TOOL_CALL_ID,
        ),
      ).toEqual({ status: 200, from: "receipt" });
      expect(targetHits).toBe(hitsAfterChild);
    });
  });

  it("settled-then-crash: exact output and evidence survive; duplicate reuses without HTTP", async () => {
    const dbPath = tempDb();
    const hitsBeforeChild = targetHits;
    const { source, sessionRoot } = childSource("settle-then-crash");
    const fixtureDir = tempDir("runtools-fixture-");
    const script = join(fixtureDir, "child.ts");
    writeFileSync(script, source);
    const child = spawn(
      "bun",
      [script, dbPath, "settle-then-crash", String(targetPort)],
      {
        stdio: ["ignore", "pipe", "pipe"],
      },
    );
    children.push(child);

    const settledLine = await waitForMarker(child, /^SETTLED:.*$/m);
    const childResult = JSON.parse(settledLine.slice("SETTLED:".length));
    const hitsAfterChild = targetHits;
    expect(hitsAfterChild - hitsBeforeChild).toBe(1);

    await killAndAwait(child);
    expect(child.signalCode).toBe("SIGKILL");

    await withStore(dbPath, async (store) => {
      const ops = await store.listToolOperations(RUN_ID);
      expect(ops).toHaveLength(1);
      expect(ops[0]).toMatchObject({
        toolCallId: TOOL_CALL_ID,
        toolName: "http_request",
        state: "settled",
      });
      // The exact settled output and the evidence captured at settle time.
      expect(ops[0].output).toEqual({
        type: "json",
        value: { status: 200, from: "child" },
      });
      expect(ops[0].evidence).toEqual({ rootPath: sessionRoot, files: [] });
      // The pre-crash context snapshot survives alongside the operation.
      const context = await store.getContext(RUN_ID);
      expect(context?.epoch).toBe(1);
      expect(context?.messages).toEqual([
        { role: "user", content: "fetch the target" },
      ]);

      // The duplicate wrapper reuses the stored output — no HTTP request.
      const attemptId = (await store.get(RUN_ID))!.attemptId;
      const tools = wrappedProbe(store, attemptId);
      const reused = await invoke(
        tools,
        "http_request",
        {
          url: `http://127.0.0.1:${targetPort}/child`,
          method: "POST",
        },
        TOOL_CALL_ID,
      );
      expect(reused).toEqual(childResult);
      expect(targetHits).toBe(hitsAfterChild);
    });
  });
});
