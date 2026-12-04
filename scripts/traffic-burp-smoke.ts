import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ToolContext } from "../src/core/agents/offSecAgent/tools/types";
import { LocalBackends } from "../src/core/tools/backends/local";
import { localTraffic } from "../src/core/tools/backends/traffic";
import { BurpConnection, importBurpXml } from "../src/core/traffic";
import { createTrafficFixture, TRAFFIC_CANARY } from "./traffic-fixture";

function flag(name: string) {
  const i = process.argv.indexOf(name);
  return i < 0 ? undefined : process.argv[i + 1];
}
const proxy = flag("--proxy");
const mcp = flag("--mcp");
const caFile = flag("--ca");
if (
  !proxy ||
  !mcp ||
  !caFile ||
  !process.argv.includes("--dedicated-project")
) {
  console.error(
    JSON.stringify({
      status: "not-run",
      reason:
        "Requires --proxy URL --mcp URL --ca FILE --dedicated-project; optional --origin fixture-URL --xml exported-items.xml --report FILE",
    }),
  );
  process.exit(2);
}
const fixture = flag("--origin") ? undefined : await createTrafficFixture(true);
const origin = flag("--origin") ?? fixture?.url;
assert(origin);
assert(
  ["127.0.0.1", "localhost"].includes(new URL(origin).hostname),
  "Use a local fixture",
);
const root = await mkdtemp(join(tmpdir(), "apex-traffic-burp-"));
const config = {
  enabled: true,
  proxy: {
    url: proxy,
    caFile,
    commands: false,
    browserIgnoreHTTPSErrors: false,
  },
};
const ctx = {
  session: {
    id: "burp-smoke",
    rootPath: root,
    logsPath: join(root, "logs"),
    targets: [origin],
    config: { traffic: config },
  },
  agentCwd: root,
  secretValues: [TRAFFIC_CANARY],
} as unknown as ToolContext;
const store = localTraffic(ctx);
assert(store);
const connection = new BurpConnection(mcp);
const checks: string[] = [];
try {
  const backend = LocalBackends(ctx);
  const first = await backend.http.request(
    { url: origin + "/api", method: "GET" },
    { timeoutMs: 5000 },
  );
  assert(
    first.success && first.traffic?.id,
    "Trusted HTTPS through Burp failed",
  );
  checks.push("burp-https-native-ca");
  const second = await backend.http.request(
    { url: origin + "/api", method: "GET" },
    { timeoutMs: 5000 },
  );
  assert(second.success, "Second fixture request failed");
  await connection.sync(store, { dedicatedProject: true, origin, limit: 20 });
  const imported = await store.search({ source: "burp-live", url: "/api" });
  assert(
    imported.rows.length >= 2,
    "Official extension did not return both fixture exchanges; check history approval",
  );
  assert.notEqual(imported.rows[0]?.id, imported.rows[1]?.id);
  for (const row of imported.rows)
    assert(!(await store.snapshot(row.id)).content.includes(TRAFFIC_CANARY));
  checks.push("official-mcp-history", "duplicate-identities", "redaction");
  async function counter() {
    if (fixture) return fixture.requests();
    const response = await backend.http.request(
      { url: origin + "/stats" },
      { timeoutMs: 5000 },
    );
    assert(response.success);
    return (JSON.parse(response.body) as { requests: number }).requests;
  }
  const before = await counter();
  const prepared = await connection.sendToRepeater(store, first.traffic.id);
  assert(prepared.prepared && !prepared.sent);
  assert.equal(await counter(), before);
  checks.push("repeater-no-send");
  if (flag("--xml")) {
    const importedXml = await importBurpXml(flag("--xml")!, store);
    assert(importedXml.retained > 0);
    checks.push("real-xml-import");
  }
  const report = {
    status: "partial",
    revision: execFileSync("git", ["rev-parse", "HEAD"], {
      encoding: "utf8",
    }).trim(),
    bun: Bun.version,
    checks,
    notRun: [
      "browser-trusted-burp-ca",
      "live-history-reset",
      ...(flag("--xml") ? [] : ["real-xml-export-import"]),
    ],
    caSha256: new Bun.CryptoHasher("sha256")
      .update(await readFile(caFile))
      .digest("hex"),
  };
  if (flag("--report"))
    await writeFile(flag("--report")!, JSON.stringify(report, null, 2));
  console.log(JSON.stringify(report));
  process.exitCode = 2;
} finally {
  await connection.close();
  await fixture?.close();
  await rm(root, { recursive: true, force: true });
}
