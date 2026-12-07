import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { TrafficStore } from "./store";
import { TRAFFIC_LIMITS, type TrafficInput } from "./types";

const roots: string[] = [];
async function fixture(owner = "root") {
  const root = await mkdtemp(join(tmpdir(), "apex-traffic-test-"));
  roots.push(root);
  return {
    root,
    store: new TrafficStore(root, owner, (text) =>
      text.replaceAll("known-secret", "[REDACTED]"),
    ),
  };
}
const exchange: TrafficInput = {
  source: "http",
  url: "https://example.test/api",
  method: "POST",
  requestHeaders: [{ name: "Content-Type", value: "application/json" }],
  responseHeaders: [{ name: "Content-Type", value: "application/json" }],
  requestBody: '"hello"',
  responseBody: '"world"',
  status: 200,
};
afterEach(async () => {
  await Promise.all(
    roots.splice(0).map((root) => rm(root, { recursive: true, force: true })),
  );
});

describe("retained traffic", () => {
  it("keeps 1,000 exchanges outside read results and retains bounded pagination after reopen", async () => {
    const { root, store } = await fixture();
    for (let i = 0; i < 1000; i++)
      expect(
        (
          await store.capture({
            ...exchange,
            url: `https://example.test/api/${i}`,
          })
        ).id,
      ).toBeTruthy();
    const reopened = new TrafficStore(root, "root");
    const first = await reopened.search({});
    expect(first.rows).toHaveLength(20);
    expect(Buffer.byteLength(JSON.stringify(first))).toBeLessThanOrEqual(
      TRAFFIC_LIMITS.searchBytes,
    );
    const next = await reopened.search({ cursor: first.nextCursor! });
    expect(next.rows[0]?.id).not.toBe(first.rows[0]?.id);
    expect(JSON.stringify(first)).not.toContain("world");
  });

  it("rejects sibling reads, replay, traversal and modified artifacts", async () => {
    const { root, store } = await fixture("worker-a");
    const { id } = await store.capture(exchange);
    const sibling = new TrafficStore(root, "worker-b");
    expect((await sibling.search({})).rows).toEqual([]);
    await expect(sibling.read({ id: id! })).rejects.toThrow("owner");
    await expect(sibling.resolveRequest(id!)).rejects.toThrow("owner");
    await expect(store.read({ id: "../../etc/passwd" })).rejects.toThrow(
      "Invalid",
    );
    await writeFile(join(root, "traffic", `${id}.json`), "{}");
    await expect(store.read({ id: id! })).rejects.toThrow("digest");
  });

  it("grants a judge reads and replay from only its submitting owner across reopen", async () => {
    const { root, store } = await fixture("worker-a");
    const parent = await store.capture(exchange);
    const sibling = await new TrafficStore(root, "worker-b").capture(exchange);
    const judge = new TrafficStore(
      root,
      "judge",
      undefined,
      undefined,
      "worker-a",
    );
    const own = await judge.capture(exchange);
    const reopened = new TrafficStore(
      root,
      "judge",
      undefined,
      undefined,
      "worker-a",
    );
    expect((await reopened.search({})).rows.map((row) => row.id)).toEqual([
      parent.id,
      own.id,
    ]);
    expect(
      (await reopened.read({ id: parent.id!, section: "responseBody" }))
        .content,
    ).toBe('"world"');
    expect(await reopened.resolveRequest(parent.id!)).toMatchObject({
      replayOf: parent.id,
    });
    await expect(reopened.read({ id: sibling.id! })).rejects.toThrow("owner");
    await expect(reopened.resolveRequest(sibling.id!)).rejects.toThrow("owner");
    expect((await store.search({})).rows.map((row) => row.id)).toEqual([
      parent.id,
    ]);
    expect(
      (await new TrafficStore(root, "judge").search({})).rows.map(
        (row) => row.id,
      ),
    ).toEqual([own.id]);
    const otherSession = await fixture("worker-a");
    await expect(otherSession.store.read({ id: parent.id! })).rejects.toThrow(
      "owner",
    );
  });

  it("does not treat a missing catalog owner as an implicit read grant", async () => {
    const { root, store } = await fixture();
    const { id } = await store.capture(exchange);
    const index = join(root, "traffic", "index.jsonl");
    const entry = JSON.parse(await readFile(index, "utf8"));
    delete entry.owner;
    await writeFile(index, `${JSON.stringify(entry)}\n`);
    expect((await store.search({})).rows).toEqual([]);
    await expect(store.read({ id: id! })).rejects.toThrow("owner");
  });

  it("sanitizes before retention and refuses replay of redacted bodies", async () => {
    const { root, store } = await fixture();
    const { id } = await store.capture({
      ...exchange,
      url: "https://example.test/api?token=secret-value",
      requestHeaders: [
        { name: "Authorization", value: "Bearer secret-value" },
        { name: "Content-Type", value: "application/json" },
      ],
      requestBody: '{"password":"secret-value","value":"known-secret"}',
    });
    const saved = await readFile(join(root, "traffic", `${id}.json`), "utf8");
    expect(saved).not.toContain("secret-value");
    expect(saved).not.toContain("known-secret");
    await expect(store.resolveRequest(id!)).rejects.toThrow();
    const replay = await store.resolveRequest(id!, {
      url: exchange.url,
      body: "new body",
      headers: { Authorization: "Bearer current" },
    });
    expect(replay.method).toBe("POST");
    expect(replay.body).toBe("new body");
    expect(replay.headers.Authorization).toBe("Bearer current");
  });

  it("preserves unredacted URL and form bytes, including duplicate values and escape spelling", async () => {
    const { store } = await fixture();
    const input = {
      ...exchange,
      url: "https://example.test/a%2fb?note=a%20b&note=c%2fd",
      requestHeaders: [
        { name: "Content-Type", value: "application/x-www-form-urlencoded" },
      ],
      requestBody: "note=a%20b&note=c%2fd",
    };
    const result = await store.capture(input);
    const replay = await store.resolveRequest(result.id!);
    expect(replay.url).toBe(input.url);
    expect(replay.body).toBe(input.requestBody);
  });

  it.each([
    "fixture%2Bsecret/value",
    "fixture%2Bsecret%2Fvalue%zz",
  ])("does not retain encoded credentials in a partly encoded or malformed path: %s", async (path) => {
    const { root } = await fixture();
    const store = new TrafficStore(root, "root", (text) =>
      text.replaceAll("fixture+secret/value", "[REDACTED]"),
    );
    const result = await store.capture({
      ...exchange,
      url: `https://example.test/${path}`,
    });
    const snapshot = JSON.parse((await store.read({ id: result.id! })).content);
    expect(snapshot.url).not.toContain("fixture");
    expect(snapshot.urlRedacted).toBe(true);
    await expect(store.resolveRequest(result.id!)).rejects.toThrow();
  });

  it("never replays a retained prefix or collapsed duplicate header", async () => {
    const { store } = await fixture();
    const partial = await store.capture({
      ...exchange,
      requestBody: "a".repeat(300000),
    });
    await expect(store.resolveRequest(partial.id!)).rejects.toThrow(
      "incomplete",
    );
    const duplicate = await store.capture({
      ...exchange,
      requestBody: "",
      requestHeaders: [
        { name: "X-Test", value: "one" },
        { name: "x-test", value: "two" },
      ],
    });
    await expect(store.resolveRequest(duplicate.id!)).rejects.toThrow(
      "faithfully",
    );
    const truncatedName = await store.capture({
      ...exchange,
      requestBody: "",
      requestHeaders: [{ name: "X-" + "a".repeat(130), value: "one" }],
    });
    await expect(store.resolveRequest(truncatedName.id!)).rejects.toThrow(
      "faithfully",
    );
  });

  it("bounds escaped and multibyte reads with advancing byte offsets", async () => {
    const { store } = await fixture();
    const body = "🙂\u0001".repeat(10000);
    const { id } = await store.capture({
      ...exchange,
      responseBody: JSON.stringify(body),
    });
    let offset: number | null = 0;
    let restored = "";
    while (offset !== null) {
      const result = await store.read({
        id: id!,
        section: "responseBody",
        offset,
      });
      expect(Buffer.byteLength(JSON.stringify(result))).toBeLessThanOrEqual(
        TRAFFIC_LIMITS.readBytes,
      );
      expect(result.content).not.toContain("�");
      if (result.nextOffset !== null)
        expect(result.nextOffset).toBeGreaterThan(offset);
      restored += result.content;
      offset = result.nextOffset;
    }
    expect(JSON.parse(restored)).toBe(body);
  });

  it("reports quota failure and keeps earlier referenced evidence readable", async () => {
    const { root, store } = await fixture();
    const first = await store.capture(exchange);
    await writeFile(
      join(root, "traffic", "quota.json"),
      JSON.stringify({ records: 10000, bytes: 1000 }),
    );
    expect((await store.capture(exchange)).id).toBeUndefined();
    expect((await store.search({})).health).toContain("degraded");
    expect((await store.read({ id: first.id! })).id).toBe(first.id);
  });
});
