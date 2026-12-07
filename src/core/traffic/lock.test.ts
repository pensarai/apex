import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { mkdir, mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { withTrafficLock } from "./lock";
import { TrafficStore } from "./store";

const roots: string[] = [];
afterEach(async () => {
  await Promise.all(
    roots.splice(0).map((root) => rm(root, { recursive: true, force: true })),
  );
});
async function fixture() {
  const root = await mkdtemp(join(tmpdir(), "apex-traffic-lock-"));
  roots.push(root);
  return {
    root,
    store: new TrafficStore(root, "root"),
    lock: join(root, "traffic", ".write-lock.sqlite"),
  };
}
const exchange = {
  source: "http" as const,
  method: "GET",
  url: "https://example.test/",
  responseBody: "immutable evidence",
};

describe("traffic writer ownership", () => {
  it("recovers after a killed process without changing retained evidence", async () => {
    const { root, store, lock } = await fixture();
    const first = await store.capture(exchange);
    const before = await store.read({ id: first.id! });
    const child = spawn(
      "bun",
      [
        "--no-env-file",
        "-e",
        `
      import { withTrafficLock } from ${JSON.stringify(join(import.meta.dirname, "lock.ts"))};
      await withTrafficLock(${JSON.stringify(lock)}, async () => {
        console.log("locked");
        await new Promise(() => setInterval(() => {}, 1000));
      });
    `,
      ],
      { stdio: ["ignore", "pipe", "pipe"] },
    );
    const exited = once(child, "exit");
    try {
      await new Promise<void>((resolve, reject) => {
        child.stdout.on("data", (chunk) => {
          if (String(chunk).includes("locked")) resolve();
        });
        child.once("error", reject);
        child.once("exit", () =>
          reject(new Error("Lock fixture exited before acquiring")),
        );
      });
      expect((await store.capture(exchange)).id).toBeUndefined();
      child.kill("SIGKILL");
      await exited;
      const reopened = new TrafficStore(root, "root");
      expect((await reopened.capture(exchange)).id).toBeTruthy();
      expect(await reopened.read({ id: first.id! })).toEqual(before);
      expect((await reopened.search({})).rows).toHaveLength(2);
    } finally {
      child.kill("SIGKILL");
      await exited;
    }
  });

  it("never steals a live lock and accepts writes after its release", async () => {
    const { store, lock } = await fixture();
    await withTrafficLock(lock, async () => {
      expect((await store.capture(exchange)).id).toBeUndefined();
      expect((await store.search({})).rows).toHaveLength(0);
      const external = execFileSync(
        "bun",
        [
          "--no-env-file",
          "-e",
          `
        import { withTrafficLock } from ${JSON.stringify(join(import.meta.dirname, "lock.ts"))};
        try {
          await withTrafficLock(${JSON.stringify(lock)}, async () => console.log("acquired"));
        } catch { console.log("blocked"); }
      `,
        ],
        { encoding: "utf8", timeout: 10_000 },
      );
      expect(external.trim()).toBe("blocked");
    });
    expect((await store.capture(exchange)).id).toBeTruthy();
  });

  it("serializes different owners and ignores abandoned legacy directory locks", async () => {
    const { root } = await fixture();
    await mkdir(join(root, "traffic", ".lock"), { recursive: true });
    const owners = Array.from(
      { length: 8 },
      (_, i) => new TrafficStore(root, `worker-${i}`),
    );
    const captured = await Promise.all(
      owners.map((store) => store.capture(exchange)),
    );
    expect(captured.every((record) => record.id)).toBe(true);
    expect(new Set(captured.map((record) => record.id)).size).toBe(
      owners.length,
    );
    for (const store of owners)
      expect((await store.search({})).rows).toHaveLength(1);
    const quota = JSON.parse(
      await readFile(join(root, "traffic", "quota.json"), "utf8"),
    );
    expect(quota.records).toBe(owners.length);
  });
});
