import { execFileSync } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { BurpConnection, importBurpXml, normalizeBurpExchange } from "./burp";
import { TrafficStore } from "./store";

const roots: string[] = [];
afterEach(async () => {
  await Promise.all(
    roots.splice(0).map((root) => rm(root, { recursive: true, force: true })),
  );
});
const request =
  "POST /api HTTP/1.1\r\nHost: example.test\r\nContent-Type: text/plain\r\n\r\npayload";
const response = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nresult";

describe("Burp ingestion fidelity", () => {
  it("releases the MCP transport under the Bun CLI runtime", () => {
    expect(() =>
      execFileSync(
        "bun",
        [
          "-e",
          `import { BurpConnection } from ${JSON.stringify(join(import.meta.dirname, "burp.ts"))}; await new BurpConnection("http://127.0.0.1:1/mcp").close();`,
        ],
        { timeout: 10000, stdio: "pipe" },
      ),
    ).not.toThrow();
  });
  it("pages private MCP history, detects a reset and prepares Repeater without dispatching HTTP", async () => {
    const root = await mkdtemp(join(tmpdir(), "apex-burp-mcp-"));
    roots.push(root);
    const calls: string[] = [];
    let history = [
      JSON.stringify({
        request: request.replace("POST /api", "POST https://example.test/api"),
        response,
      }),
      JSON.stringify({
        request: request.replace("POST /api", "POST https://example.test/api"),
        response,
      }),
    ];
    const server = createServer(async (req, res) => {
      if (req.method !== "POST") {
        res.writeHead(405).end();
        return;
      }
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(Buffer.from(chunk));
      const message = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      if (message.id === undefined) {
        res.writeHead(202).end();
        return;
      }
      let result: unknown;
      if (message.method === "initialize")
        result = {
          protocolVersion: message.params.protocolVersion,
          capabilities: { tools: {} },
          serverInfo: { name: "Burp fixture", version: "1" },
        };
      else if (message.method === "tools/call") {
        calls.push(message.params.name);
        if (message.params.name === "get_proxy_http_history") {
          expect(message.params.arguments.count).toBe(1);
          result = {
            content: [
              {
                type: "text",
                text:
                  history[message.params.arguments.offset] ??
                  "Reached end of items",
              },
            ],
          };
        } else if (message.params.name === "create_repeater_tab") {
          expect(message.params.arguments).toMatchObject({
            targetHostname: "example.test",
            targetPort: 443,
            usesHttps: true,
          });
          result = { content: [{ type: "text", text: "Executed tool" }] };
        }
      }
      res
        .writeHead(200, { "content-type": "application/json" })
        .end(JSON.stringify({ jsonrpc: "2.0", id: message.id, result }));
    });
    await new Promise<void>((resolve) =>
      server.listen(0, "127.0.0.1", resolve),
    );
    const address = server.address();
    if (!address || typeof address === "string")
      throw new Error("Missing fixture port");
    const connection = new BurpConnection(
      `http://127.0.0.1:${address.port}/mcp`,
    );
    const store = new TrafficStore(root, "root");
    try {
      expect(
        await connection.sync(store, { dedicatedProject: true }),
      ).toMatchObject({ retained: 2, gap: false });
      const rows = (await store.search({})).rows;
      expect(rows).toHaveLength(2);
      expect(rows[0]?.id).not.toBe(rows[1]?.id);
      expect(await connection.sendToRepeater(store, rows[0]!.id)).toMatchObject(
        { prepared: true, sent: false },
      );
      history = [
        JSON.stringify({
          request: request.replace(
            "POST /api",
            "POST https://example.test/reset",
          ),
          response,
        }),
      ];
      expect(
        await connection.sync(store, { dedicatedProject: true }),
      ).toMatchObject({ retained: 1, gap: true });
      expect(
        calls.every((name) =>
          ["get_proxy_http_history", "create_repeater_tab"].includes(name),
        ),
      ).toBe(true);
    } finally {
      await connection.close();
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
  it("does not invent time or an unambiguous URL from live history", () => {
    const input = {
      source: "burp-live" as const,
      sourceRef: "generation:0",
      request,
      response,
    };
    expect(() => normalizeBurpExchange(input)).toThrow("scheme/port");
    const record = normalizeBurpExchange({
      ...input,
      origin: "https://example.test",
    });
    expect(record.observedAt).toBeUndefined();
    expect(record.urlInferred).toBe(true);
    expect(record.url).toBe("https://example.test/api");
    expect(
      normalizeBurpExchange({
        ...input,
        origin: "https://example.test",
        request: `${request}... (truncated)`,
      }).requestBodyState,
    ).toBe("truncated");
  });

  it("imports selected base64 XML without treating import time as target execution", async () => {
    const root = await mkdtemp(join(tmpdir(), "apex-burp-"));
    roots.push(root);
    const path = join(root, "selected.xml");
    await writeFile(
      path,
      `<?xml version="1.0"?><!DOCTYPE items [<!ELEMENT items (item*)>]><items><item><url>https://example.test/api</url><request base64="true">${Buffer.from(request).toString("base64")}</request><response base64="true">${Buffer.from(response).toString("base64")}</response></item></items>`,
    );
    const store = new TrafficStore(root, "root");
    expect(await importBurpXml(path, store)).toMatchObject({
      retained: 1,
      omitted: 0,
    });
    const row = (await store.search({})).rows[0]!;
    const snapshot = JSON.parse((await store.snapshot(row.id)).content);
    expect(snapshot.observedAt).toBeUndefined();
    expect(snapshot.importedAt).toBeTruthy();
    expect((await store.resolveRequest(row.id)).body).toBe("payload");
  });

  it("rejects entity expansion and shared-project live polling", async () => {
    const root = await mkdtemp(join(tmpdir(), "apex-burp-"));
    roots.push(root);
    const path = join(root, "entities.xml");
    await writeFile(
      path,
      '<!DOCTYPE items [<!ENTITY secret SYSTEM "file:///etc/passwd">]><items>&secret;</items>',
    );
    const store = new TrafficStore(root, "root");
    await expect(importBurpXml(path, store)).rejects.toThrow("import failed");
    expect((await store.search({})).rows).toEqual([]);
    const connection = new BurpConnection("http://127.0.0.1:1/mcp");
    try {
      await expect(
        connection.sync(store, { dedicatedProject: false }),
      ).rejects.toThrow("dedicated");
    } finally {
      await connection.close();
    }
  });
});
