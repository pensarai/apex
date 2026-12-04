import { execFile } from "node:child_process";
import { mkdtemp, readdir, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { describe, expect, it } from "vitest";
import { BurpConnection } from "./burp";
import { TrafficStore } from "./store";

const execute = promisify(execFile);
const item = (ordinal: number) =>
  JSON.stringify({
    request: `GET https://example.test/${ordinal} HTTP/1.1\r\nHost: example.test\r\n\r\n`,
    response: "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nproof",
  });
async function fixture(history: string[]) {
  const root = await mkdtemp(join(tmpdir(), "apex-burp-resume-"));
  const state = { history, unavailable: false, offsets: [] as number[] };
  const connections: BurpConnection[] = [];
  const server = createServer(async (req, res) => {
    if (req.method !== "POST") {
      res.writeHead(405).end();
      return;
    }
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(Buffer.from(chunk));
    const message = JSON.parse(Buffer.concat(chunks).toString());
    if (message.id === undefined) {
      res.writeHead(202).end();
      return;
    }
    let result: unknown;
    if (message.method === "initialize") {
      result = {
        protocolVersion: message.params.protocolVersion,
        capabilities: { tools: {} },
        serverInfo: { name: "Burp fixture", version: "1" },
      };
    } else {
      const offset = message.params.arguments.offset;
      state.offsets.push(offset);
      result = {
        isError: state.unavailable,
        content: [
          {
            type: "text",
            text: state.unavailable
              ? "History access denied"
              : (state.history[offset] ?? "Reached end of items"),
          },
        ],
      };
    }
    res
      .writeHead(200, { "content-type": "application/json" })
      .end(JSON.stringify({ jsonrpc: "2.0", id: message.id, result }));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (!address || typeof address === "string")
    throw new Error("Missing fixture address");
  const endpoint = `http://127.0.0.1:${address.port}/mcp`;
  const connect = (url = endpoint) => {
    const connection = new BurpConnection(url);
    connections.push(connection);
    return connection;
  };
  return {
    root,
    state,
    endpoint,
    connect,
    store: new TrafficStore(root, "root"),
    async close() {
      for (const connection of connections) await connection.close();
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await rm(root, { recursive: true, force: true });
    },
  };
}

describe("durable Burp imports", () => {
  it("resumes separate CLI processes beyond the first page without duplicates", async () => {
    const f = await fixture(Array.from({ length: 25 }, (_, i) => item(i)));
    try {
      const script = join(f.root, "cli.ts");
      await writeFile(
        script,
        `
        import { mock } from "bun:test";
        mock.module(${JSON.stringify(join(import.meta.dirname, "../session/index.ts"))}, () => ({ sessions: {
          get: async () => (${JSON.stringify({ id: "fixture", rootPath: f.root, targets: ["https://example.test"], config: { traffic: { enabled: true } } })}),
        }}));
        const { runTrafficCli } = await import(${JSON.stringify(join(import.meta.dirname, "../../cli/traffic.ts"))});
        await runTrafficCli(["burp-sync", "--session", "fixture", "--mcp-url", ${JSON.stringify(f.endpoint)}, "--dedicated-project"]);
      `,
      );
      const run = async () =>
        JSON.parse(
          (
            await execute("bun", ["--no-env-file", script], {
              cwd: f.root,
              env: { PATH: process.env.PATH, OTEL_SDK_DISABLED: "true" },
              timeout: 15_000,
            })
          ).stdout,
        );
      expect(await run()).toMatchObject({ retained: 20, nextOffset: 20 });
      expect(await run()).toMatchObject({ retained: 5, nextOffset: 25 });
      expect(await run()).toMatchObject({ retained: 0, nextOffset: 25 });
      const first = await f.store.search({});
      const last = await f.store.search({ cursor: first.nextCursor! });
      const rows = [...first.rows, ...last.rows];
      expect(rows).toHaveLength(25);
      expect(new Set(rows.map((row) => row.url)).size).toBe(25);
      expect(rows.at(-1)?.url).toBe("https://example.test/24");
      f.state.history = [item(100)];
      expect(await run()).toMatchObject({
        retained: 1,
        gap: true,
        nextOffset: 1,
      });
      expect(await f.store.snapshot(rows[0]!.id)).toHaveProperty("sha256");
    } finally {
      await f.close();
    }
  });

  it.each([
    ["oversized", "x".repeat(32769)],
    ["malformed", "{"],
    ["unsupported", JSON.stringify({ message: "unsupported" })],
  ])("advances past an %s item and resumes after reopening", async (_kind, bad) => {
    const f = await fixture([bad, item(1)]);
    try {
      expect(
        await f.connect().sync(f.store, { dedicatedProject: true, limit: 1 }),
      ).toMatchObject({ omitted: 1, retained: 0, nextOffset: 1 });
      expect(
        await f.connect().sync(f.store, { dedicatedProject: true }),
      ).toMatchObject({ omitted: 0, retained: 1, nextOffset: 2, gap: false });
      expect((await f.store.search({})).rows).toHaveLength(1);
    } finally {
      await f.close();
    }
  });

  it("surfaces MCP access errors without advancing the saved cursor", async () => {
    const f = await fixture([item(0), item(1)]);
    try {
      await f.connect().sync(f.store, { dedicatedProject: true, limit: 1 });
      f.state.unavailable = true;
      await expect(
        f.connect().sync(f.store, { dedicatedProject: true }),
      ).rejects.toThrow("history unavailable");
      f.state.unavailable = false;
      expect(
        await f.connect().sync(f.store, { dedicatedProject: true }),
      ).toMatchObject({ retained: 1, nextOffset: 2, gap: false });
    } finally {
      await f.close();
    }
  });

  it("isolates checkpoints by session, owner, endpoint and origin", async () => {
    const f = await fixture([item(0), item(1)]);
    const options = { dedicatedProject: true, limit: 1 };
    try {
      await f.connect().sync(f.store, options);
      for (const [store, endpoint, origin] of [
        [
          new TrafficStore(join(f.root, "other-session"), "root"),
          f.endpoint,
          undefined,
        ],
        [new TrafficStore(f.root, "worker"), f.endpoint, undefined],
        [f.store, `${f.endpoint}/other`, undefined],
        [f.store, f.endpoint, "https://example.test"],
      ] as const) {
        expect(
          await f.connect(endpoint).sync(store, { ...options, origin }),
        ).toMatchObject({ retained: 1, nextOffset: 1 });
      }
      expect(await f.connect().sync(f.store, options)).toMatchObject({
        retained: 1,
        nextOffset: 2,
      });
    } finally {
      await f.close();
    }
  });

  it("serializes concurrent importers and rejects corrupt checkpoints", async () => {
    const f = await fixture([item(0), item(1)]);
    try {
      const results = await Promise.all(
        [f.connect(), f.connect()].map((connection) =>
          connection.sync(f.store, { dedicatedProject: true, limit: 1 }),
        ),
      );
      expect(results.map((result) => result.nextOffset).sort()).toEqual([1, 2]);
      expect((await f.store.search({})).rows).toHaveLength(2);
      const checkpoint = (await readdir(f.store.directory)).find(
        (name) => name.startsWith("burp-") && name.endsWith(".json"),
      );
      await writeFile(join(f.store.directory, checkpoint!), "{}");
      await expect(
        f.connect().sync(f.store, { dedicatedProject: true }),
      ).rejects.toThrow("Invalid Burp history checkpoint");
      expect((await f.store.search({})).rows).toHaveLength(2);
    } finally {
      await f.close();
    }
  });
});
