import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PlaywrightMcpSession } from "../src/core/agents/offSecAgent/tools/playwrightMcp";
import { TrafficStore } from "../src/core/traffic";

const engine = process.argv[2] ?? "chrome";
if (engine !== "chrome" && engine !== "camoufox")
  throw new Error("Expected chrome or camoufox");
const root = await mkdtemp(join(tmpdir(), "apex-traffic-smoke-"));
const received: string[] = [];
const server = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  fetch(request) {
    received.push(request.headers.get("x-apex-test") ?? "missing");
    const path = new URL(request.url).pathname;
    const body =
      path === "/"
        ? '<html><body><script>fetch("/api").then(() => { document.body.dataset.ready = String(true); });</script>Traffic fixture</body></html>'
        : "ok-probe";
    return new Response(body, {
      headers: {
        "content-type": path === "/" ? "text/html" : "text/plain",
        "content-length": String(Buffer.byteLength(body)),
      },
    });
  },
});
const store = new TrafficStore(root, "smoke");
const session = new PlaywrightMcpSession({
  headless: true,
  engine,
  traffic: { capture: (record) => store.capture(record) },
  headerPolicy: {
    allowedHosts: ["127.0.0.1"],
    allowedPorts: [server.port!],
    headers: { "X-Apex-Test": "routed" },
  },
});
try {
  await session.callTool("browser_navigate", {
    url: `http://127.0.0.1:${server.port}/`,
  });
  const action = await session.callTool("browser_run_code", {
    code: "async page => { await page.locator('body[data-ready]').waitFor(); const popup = await page.context().newPage(); await popup.goto(page.url() + 'popup'); await popup.waitForLoadState('networkidle'); await Promise.allSettled([...page.context().__apexTraffic.pending]); return { dropped: page.context().__apexTraffic.dropped }; }",
  });
  if (typeof action === "string" && action.includes("TimeoutError"))
    throw new Error(action);
  const results = await store.search({ includeStatic: true });
  if (results.rows.length < 3)
    throw new Error(
      `Expected initial navigation, XHR and popup; got ${JSON.stringify(results)}`,
    );
  const api = results.rows.find((row) => row.url.endsWith("/api"));
  if (!api) throw new Error("XHR missing");
  const response = await store.read({ id: api.id, section: "responseBody" });
  if (response.content !== "ok-probe")
    throw new Error(`XHR body missing: ${JSON.stringify(response)}`);
  if (received.some((header) => header !== "routed"))
    throw new Error("Effective header routing changed");
  console.log(
    JSON.stringify({
      engine,
      exchanges: results.rows.length,
      firstNavigation: true,
      xhrBody: true,
      popup: true,
      effectiveHeaders: true,
    }),
  );
} finally {
  await session.disconnect();
  server.stop(true);
  await rm(root, { recursive: true, force: true });
}
