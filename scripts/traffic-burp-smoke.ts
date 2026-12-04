import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline/promises";
import { PlaywrightMcpSession } from "../src/core/agents/offSecAgent/tools/playwrightMcp";
import type { ToolContext } from "../src/core/agents/offSecAgent/tools/types";
import { LocalBackends } from "../src/core/tools/backends/local";
import {
  captureTraffic,
  localTraffic,
} from "../src/core/tools/backends/traffic";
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
        "Requires --proxy URL --mcp URL --ca FILE --dedicated-project; optional --origin fixture-URL --xml exported-items.xml --browsers --manual-reset --report FILE",
    }),
  );
  process.exit(2);
}
const fixture = flag("--origin") ? undefined : await createTrafficFixture(true);
const origin =
  flag("--origin") ?? fixture?.url.replace("127.0.0.1", "localhost");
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
  const fixtureUrl = `${origin}/api?apex_fixture=${randomUUID()}`;
  const first = await backend.http.request(
    { url: fixtureUrl, method: "GET" },
    { timeoutMs: 5000 },
  );
  assert(
    first.success && first.traffic?.id,
    "Trusted HTTPS through Burp failed",
  );
  checks.push("burp-https-native-ca");
  const second = await backend.http.request(
    { url: fixtureUrl, method: "GET" },
    { timeoutMs: 5000 },
  );
  assert(second.success, "Second fixture request failed");
  let imported = await store.search({ source: "burp-live", url: fixtureUrl });
  for (let page = 0; page < 10 && imported.rows.length < 2; page++) {
    const result = await connection.sync(store, {
      dedicatedProject: true,
      origin,
      limit: 20,
    });
    imported = await store.search({ source: "burp-live", url: fixtureUrl });
    if (result.retained + result.omitted === 0) break;
  }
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
    const exported = await store.search({
      source: "burp-xml",
      url: `${origin}/api`,
    });
    assert(exported.rows.length > 0, "XML export has no fixture exchanges");
    for (const row of exported.rows) {
      const snapshot = (await store.snapshot(row.id)).content;
      assert(snapshot.includes("retained-response"));
      assert(!snapshot.includes(TRAFFIC_CANARY));
    }
    checks.push("real-xml-import");
  }
  if (process.argv.includes("--browsers")) {
    for (const engine of ["chrome", "camoufox"] as const) {
      const priorIds = new Set(
        (await store.search({ source: "browser" })).rows.map((row) => row.id),
      );
      const session = new PlaywrightMcpSession({
        headless: true,
        engine,
        traffic: {
          capture: (input) => captureTraffic(ctx, input),
          onGap: () => store.markGap(),
          proxy: config.proxy,
        },
      });
      try {
        const result = JSON.stringify(
          await session.callTool("browser_navigate", { url: origin }),
        );
        assert(
          !/### Error|net::ERR_|SEC_ERROR|SSL_ERROR/.test(result),
          `${engine} rejected the Burp certificate: ${result.slice(0, 500)}`,
        );
        const drained = await session.callTool("browser_run_code", {
          code: "async page => { await Promise.allSettled([...page.context().__apexTraffic.pending]); return 'drained'; }",
        });
        assert(
          !JSON.stringify(drained).includes("### Error"),
          `${engine} capture drain failed`,
        );
        assert(
          (await store.search({ source: "browser" })).rows.some(
            (row) => !priorIds.has(row.id),
          ),
          `${engine} capture missing`,
        );
        checks.push(`${engine}-trusted-burp-ca`);
      } finally {
        await session.disconnect();
      }
    }
  }
  if (process.argv.includes("--manual-reset")) {
    const prior = imported.rows[0];
    assert(prior);
    const snapshot = await store.snapshot(prior.id);
    const prompt = createInterface({
      input: process.stdin,
      output: process.stdout,
    });
    try {
      await prompt.question(
        "Clear only the disposable fixture history in Burp, then press Enter: ",
        { signal: AbortSignal.timeout(300000) },
      );
    } finally {
      prompt.close();
    }
    const resetUrl = `${fixtureUrl}&after_reset=true`;
    assert(
      (await backend.http.request({ url: resetUrl }, { timeoutMs: 5000 }))
        .success,
    );
    const reset = await connection.sync(store, {
      dedicatedProject: true,
      origin,
      limit: 20,
    });
    assert(reset.gap, "Burp history reset was not detected");
    assert.equal(
      (await store.search({ source: "burp-live", url: resetUrl })).rows.length,
      1,
    );
    assert.equal(
      (await store.snapshot(prior.id)).content,
      snapshot.content,
      "History reset changed retained evidence",
    );
    checks.push("live-history-reset");
  }
  const notRun = [
    ...(process.argv.includes("--browsers") ? [] : ["browser-trusted-burp-ca"]),
    ...(process.argv.includes("--manual-reset") ? [] : ["live-history-reset"]),
    ...(flag("--xml") ? [] : ["real-xml-export-import"]),
  ];
  const report = {
    status: notRun.length ? "partial" : "passed",
    revision:
      process.env.APEX_TEST_REVISION ??
      execFileSync("git", ["rev-parse", "HEAD"], {
        encoding: "utf8",
      }).trim(),
    bun: Bun.version,
    checks,
    notRun,
    caSha256: new Bun.CryptoHasher("sha256")
      .update(await readFile(caFile))
      .digest("hex"),
  };
  if (flag("--report"))
    await writeFile(flag("--report")!, JSON.stringify(report, null, 2));
  console.log(JSON.stringify(report));
  process.exitCode = notRun.length ? 2 : 0;
} finally {
  await connection.close();
  await fixture?.close();
  await rm(root, { recursive: true, force: true });
}
