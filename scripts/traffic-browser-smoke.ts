import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createBrowserToolset } from "../src/core/agents/offSecAgent/tools/browserTools";
import { httpRequest } from "../src/core/agents/offSecAgent/tools/httpRequest";
import { PlaywrightMcpSession } from "../src/core/agents/offSecAgent/tools/playwrightMcp";
import {
  readTraffic,
  searchTraffic,
} from "../src/core/agents/offSecAgent/tools/traffic";
import type { ToolContext } from "../src/core/agents/offSecAgent/tools/types";
import {
  CanonicalCapabilityInvoker,
  CodeModeRuntime,
} from "../src/core/code-mode";
import { AgentEventBus } from "../src/core/eventBus";
import {
  captureTraffic,
  localTraffic,
} from "../src/core/tools/backends/traffic";
import { TRAFFIC_LIMITS } from "../src/core/traffic";
import { createTrafficFixture, TRAFFIC_CANARY } from "./traffic-fixture";

function flag(name: string) {
  const i = process.argv.indexOf(name);
  return i < 0 ? undefined : process.argv[i + 1];
}
const engine = process.argv[2] ?? "chrome";
assert(
  engine === "chrome" || engine === "camoufox",
  "Expected chrome or camoufox",
);
const count = Number(flag("--requests") ?? 1000);
assert(
  Number.isSafeInteger(count) && count >= 1 && count <= 1000,
  "--requests must be 1..1000",
);
const fixture = createTrafficFixture();
const url = fixture.url;
const root = await mkdtemp(join(tmpdir(), "apex-traffic-smoke-"));
const bus = new AgentEventBus();
const events: unknown[] = [];
for (const name of ["text-delta", "tool-result", "tool-call-start"] as const)
  bus.on(name, (event) => events.push(event));
const ctx = {
  session: {
    id: "traffic-smoke",
    rootPath: root,
    logsPath: join(root, "logs"),
    targets: [url],
    config: { traffic: { enabled: true }, allowDestructiveActions: true },
  },
  activeToolNames: ["http_request", "search_traffic", "read_traffic"],
  eventBus: bus,
  secretValues: [TRAFFIC_CANARY],
  target: url,
  agentCwd: root,
} as unknown as ToolContext;
const store = localTraffic(ctx);
assert(store);
let persistenceOmissions = 0;
const session = new PlaywrightMcpSession({
  headless: true,
  engine,
  traffic: {
    capture: async (input) => {
      const result = await captureTraffic(ctx, input);
      if (result && !result.id && result.state !== "out-of-scope")
        persistenceOmissions++;
      return result;
    },
    onGap: () => store.markGap(),
  },
  headerPolicy: {
    allowedHosts: [new URL(url).hostname],
    allowedPorts: [Number(new URL(url).port) || 443],
    headers: { "X-Apex-Test": "routed" },
  },
});
ctx.browserSession = session;
const browser = createBrowserToolset(ctx);
const capabilities = {
  browser_evaluate: browser.browser_evaluate,
  search_traffic: searchTraffic(ctx),
  read_traffic: readTraffic(ctx),
};
const invoker = new CanonicalCapabilityInvoker({
  tools: capabilities,
  allowedTools: Object.keys(capabilities),
  eventBus: bus,
  sessionId: "traffic-smoke",
  getMessageId: () => "traffic-message",
});
const runtime = new CodeModeRuntime(invoker);
const visible: unknown[] = [];
const options = { toolCallId: "traffic-navigation", messages: [] };
async function drain() {
  const output = await session.callTool("browser_run_code", {
    code: "async page => { await Promise.allSettled([...page.context().__apexTraffic.pending]); return 'traffic-dropped=' + page.context().__apexTraffic.dropped; }",
  });
  assert(!JSON.stringify(output).includes("### Error"), "Browser drain failed");
  const dropped = /traffic-dropped=(\d+)/.exec(JSON.stringify(output));
  assert(dropped, "Browser capture health missing");
  return Number(dropped[1]) + persistenceOmissions;
}
try {
  const navigation = await browser.browser_navigate.execute?.(
    { url, toolCallDescription: "Open traffic fixture" },
    options,
  );
  assert(
    navigation && "success" in navigation && navigation.success,
    JSON.stringify(navigation),
  );
  visible.push(navigation);
  for (let start = 0; start < count; start += 100) {
    const end = Math.min(start + 100, count);
    const script = `async () => { for (let i = ${start}; i < ${end}; i++) { await fetch('/api?sample=' + i).then(r => r.text()); await new Promise(r => setTimeout(r, 10)); } return 'completed-${end}'; }`;
    const evaluated = await browser.browser_evaluate.execute?.(
      { script, toolCallDescription: "Generate background fixture traffic" },
      { ...options, toolCallId: "traffic-direct" },
    );
    assert(
      evaluated &&
        "success" in evaluated &&
        evaluated.success &&
        "result" in evaluated &&
        JSON.stringify(evaluated.result).includes(`completed-${end}`) &&
        !JSON.stringify(evaluated.result).includes("### Error"),
      JSON.stringify(evaluated),
    );
    visible.push(evaluated);
    await drain();
  }
  const posted = await session.callTool("browser_run_code", {
    code: "async page => { await page.evaluate(async () => fetch('/post', {method:'POST', body:'fixture-post'}).then(r => r.text())); return 'posted'; }",
  });
  assert(!JSON.stringify(posted).includes("### Error"), "POST failed");
  await drain();
  const capturedPost = (await store.search({ method: "POST" })).rows[0];
  assert(capturedPost, "POST missing");
  const replayed = await httpRequest(ctx).execute?.(
    {
      requestRef: capturedPost.id,
      url: undefined,
      method: undefined,
      body: "fixture-replayed",
      followRedirects: false,
      toolCallDescription: "Replay captured browser request",
    },
    options,
  );
  assert(
    replayed && typeof replayed === "object" && "traffic" in replayed,
    "Replay capture missing",
  );
  const replay = replayed as {
    success: boolean;
    body: string;
    traffic: { id: string };
  };
  assert(replay.success, JSON.stringify(replayed));
  assert.equal(replay.body, "");
  assert.notEqual(replay.traffic.id, capturedPost.id);
  assert.equal(
    JSON.parse((await store.read({ id: replay.traffic.id })).content).replayOf,
    capturedPost.id,
  );
  assert.deepEqual(fixture.received.at(-1), {
    method: "POST",
    path: "/post",
    body: "fixture-replayed",
    header: "routed",
  });
  visible.push(replayed);
  assert.equal(
    events.length,
    0,
    "Background capture emitted conversation events",
  );
  const search = await capabilities.search_traffic.execute?.(
    { includeStatic: true },
    options,
  );
  assert(
    Buffer.byteLength(JSON.stringify(search)) <= TRAFFIC_LIMITS.searchBytes,
  );
  visible.push(search);
  const first = (await store.search({ url: "/api" })).rows[0];
  assert(first, "XHR capture missing");
  const read = await capabilities.read_traffic.execute?.(
    { id: first.id, section: "responseBody" },
    options,
  );
  assert(Buffer.byteLength(JSON.stringify(read)) <= TRAFFIC_LIMITS.readBytes);
  assert(
    JSON.stringify(read).includes("retained-response"),
    "XHR body missing",
  );
  visible.push(read);
  const code = `text(await tools.call('browser_evaluate', {script: "async () => { await fetch('/api?code-mode=true').then(r=>r.text()); return 'done'; }"})); text(await tools.call('search_traffic', {})); text(await tools.call('read_traffic', {id:${JSON.stringify(first.id)},section:'responseBody'}));`;
  let cell = await runtime.execute(code, {
    parentToolCallId: "traffic-code",
    messages: [],
  });
  while (cell.status === "running") cell = await runtime.wait(cell.cellId);
  assert.equal(cell.status, "completed", cell.output);
  assert.equal(cell.metrics?.nestedCalls, 3);
  visible.push(cell.output);
  await drain();
  const popup = await session.callTool("browser_run_code", {
    code: "async page => { const popup = await page.context().newPage(); await popup.goto(page.url() + '/popup'); await popup.waitForLoadState('networkidle'); await Promise.allSettled([...page.context().__apexTraffic.pending]); return 'popup-ready'; }",
  });
  assert(!JSON.stringify(popup).includes("### Error"), "Popup capture failed");
  assert(
    (await store.search({ url: "/popup" })).rows.length > 0,
    "Popup missing",
  );
  const dropped = await drain();
  const files = (await readdir(store.directory)).filter((name) =>
    /^[a-f0-9-]+\.json$/.test(name),
  );
  assert(
    files.length + dropped >= fixture.requests(),
    `Unreported capture loss: ${files.length} retained, ${dropped} omitted, ${fixture.requests()} requested`,
  );
  if (dropped > 0) {
    for (
      let i = 0;
      i < 50 && !(await store.search({})).health.includes("degraded");
      i++
    )
      await new Promise((resolve) => setTimeout(resolve, 20));
    assert(
      (await store.search({})).health.includes("degraded"),
      "Capture loss was not reported to the agent",
    );
  }
  for (const file of files)
    assert(
      !(await readFile(join(store.directory, file), "utf8")).includes(
        TRAFFIC_CANARY,
      ),
      "Secret reached disk",
    );
  assert(
    !JSON.stringify({ visible, events }).includes(TRAFFIC_CANARY),
    "Secret reached model context",
  );
  assert(
    fixture.received.every((request) => request.header === "routed"),
    "Effective headers changed",
  );
  const before = files.length;
  await session.disconnect();
  const restarted = await browser.browser_navigate.execute?.(
    { url, toolCallDescription: "Restart browser capture" },
    { ...options, toolCallId: "traffic-restart" },
  );
  assert(
    restarted && "success" in restarted && restarted.success,
    "Browser restart failed",
  );
  await drain();
  assert(
    (await readdir(store.directory)).length > before,
    "Restart lost capture",
  );
  const report = {
    status: "passed",
    revision:
      process.env.APEX_TEST_REVISION ??
      execFileSync("git", ["rev-parse", "HEAD"], { encoding: "utf8" }).trim(),
    engine,
    bun: Bun.version,
    generatedRequests: count,
    retainedExchanges: files.length,
    droppedExchanges: dropped,
    captureHealth: (await store.search({})).health,
    checks: [
      "navigation",
      "xhr-body",
      "post",
      "browser-to-http-replay",
      "popup",
      "effective-headers",
      "background-context-isolation",
      "reported-capture-loss",
      "ordinary-tools",
      "code-mode",
      "serialized-budgets",
      "secret-redaction",
      "browser-restart",
    ],
  };
  if (flag("--report"))
    await writeFile(flag("--report")!, JSON.stringify(report, null, 2));
  console.log(JSON.stringify(report));
} catch (error) {
  const report = {
    status: "failed",
    engine,
    bun: Bun.version,
    reason: error instanceof Error ? error.message : String(error),
  };
  if (flag("--report"))
    await writeFile(flag("--report")!, JSON.stringify(report, null, 2));
  throw error;
} finally {
  await runtime.dispose();
  await session.disconnect();
  await fixture.close();
  await rm(root, { recursive: true, force: true });
}
