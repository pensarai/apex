import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { connect, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PlaywrightMcpSession } from "../src/core/agents/offSecAgent/tools/playwrightMcp";
import type { ToolContext } from "../src/core/agents/offSecAgent/tools/types";
import { LocalBackends } from "../src/core/tools/backends/local";
import { trafficCommandEnv } from "../src/core/traffic";
import { createTrafficFixture } from "./traffic-fixture";

const fixture = await createTrafficFixture(true);
const root = await mkdtemp(join(tmpdir(), "apex-traffic-tls-"));
const sockets = new Set<Socket>();
let tunnels = 0;
const proxy = createServer((_request, response) =>
  response.writeHead(405).end(),
);
proxy.on("connection", (socket) => {
  sockets.add(socket);
  socket.once("close", () => sockets.delete(socket));
});
proxy.on("connect", (request, socket, head) => {
  if (request.url !== new URL(fixture.url).host) {
    socket.end("HTTP/1.1 403 Forbidden\r\n\r\n");
    return;
  }
  tunnels++;
  const upstream = connect(
    Number(new URL(fixture.url).port),
    "127.0.0.1",
    () => {
      socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      upstream.write(head);
      socket.pipe(upstream);
      upstream.pipe(socket);
    },
  );
  sockets.add(upstream);
  upstream.once("close", () => {
    sockets.delete(upstream);
    socket.destroy();
  });
  socket.once("close", () => upstream.destroy());
  upstream.on("error", () => socket.destroy());
  socket.on("error", () => upstream.destroy());
});
await new Promise<void>((resolve) => proxy.listen(0, "127.0.0.1", resolve));
const address = proxy.address();
assert(address && typeof address !== "string");
const proxyUrl = `http://127.0.0.1:${address.port}`;
const config = {
  enabled: true,
  proxy: {
    url: proxyUrl,
    caFile: fixture.caFile,
    commands: true,
    browserIgnoreHTTPSErrors: false,
  },
};
function backend(trusted: boolean) {
  return LocalBackends({
    session: {
      rootPath: root,
      logsPath: join(root, "logs"),
      targets: [fixture.url],
      config: {
        traffic: {
          ...config,
          proxy: {
            ...config.proxy,
            caFile: trusted ? fixture.caFile : undefined,
          },
        },
      },
    },
    agentCwd: root,
  } as ToolContext);
}
async function curl(trusted: boolean) {
  const command = Bun.spawn(
    ["curl", "--max-time", "5", "-sS", fixture.url + "/api"],
    {
      env: {
        ...process.env,
        ...trafficCommandEnv({
          ...config,
          proxy: {
            ...config.proxy,
            caFile: trusted ? fixture.caFile : undefined,
          },
        }),
      },
      stdout: "pipe",
      stderr: "pipe",
    },
  );
  try {
    const [output, error, exit] = await Promise.all([
      new Response(command.stdout).text(),
      new Response(command.stderr).text(),
      command.exited,
    ]);
    return { output, error, exit };
  } finally {
    if (command.exitCode === null) command.kill();
  }
}
try {
  assert.equal(
    (
      await backend(false).http.request(
        { url: fixture.url + "/api" },
        { timeoutMs: 5000 },
      )
    ).success,
    false,
    "Untrusted native TLS unexpectedly succeeded",
  );
  assert.equal(
    (
      await backend(true).http.request(
        { url: fixture.url + "/api" },
        { timeoutMs: 5000 },
      )
    ).success,
    true,
    "Trusted native TLS failed",
  );
  assert.notEqual(
    (await curl(false)).exit,
    0,
    "Untrusted curl TLS unexpectedly succeeded",
  );
  assert.equal((await curl(true)).exit, 0, "Trusted curl TLS failed");
  const engineIndex = process.argv.indexOf("--engine");
  const selected = engineIndex < 0 ? undefined : process.argv[engineIndex + 1];
  assert(
    selected === undefined || selected === "chrome" || selected === "camoufox",
    "Invalid --engine",
  );
  const engines: Array<"chrome" | "camoufox"> = selected
    ? [selected]
    : ["chrome", "camoufox"];
  for (const engine of engines) {
    for (const insecure of [false, true]) {
      const session = new PlaywrightMcpSession({
        headless: true,
        engine,
        traffic: {
          capture: async () => ({}),
          proxy: { ...config.proxy, browserIgnoreHTTPSErrors: insecure },
        },
      });
      try {
        const before = tunnels;
        const result = JSON.stringify(
          await session.callTool("browser_navigate", { url: fixture.url }),
        );
        assert(tunnels > before, `${engine} bypassed proxy`);
        const failed = /### Error|net::ERR_|SEC_ERROR|SSL_ERROR/.test(result);
        assert.equal(
          failed,
          !insecure,
          `${engine} TLS mode ${insecure}: ${result.slice(0, 500)}`,
        );
      } finally {
        await session.disconnect();
      }
    }
  }
  for (const socket of sockets) socket.destroy();
  await new Promise<void>((resolve) => proxy.close(() => resolve()));
  const before = fixture.requests();
  assert.equal(
    (
      await backend(true).http.request(
        { url: fixture.url + "/api" },
        { timeoutMs: 1000 },
      )
    ).success,
    false,
  );
  assert.notEqual((await curl(true)).exit, 0);
  assert.equal(
    fixture.requests(),
    before,
    "Proxy failure fell back to direct origin",
  );
  const report = {
    status: "passed",
    revision: execFileSync("git", ["rev-parse", "HEAD"], {
      encoding: "utf8",
    }).trim(),
    bun: Bun.version,
    tunnels,
    checks: [
      "native-trusted-ca",
      "native-untrusted-ca",
      "curl-trusted-ca",
      "curl-untrusted-ca",
      "browser-untrusted-ca",
      "browser-explicit-tls-bypass",
      "proxy-used",
      "proxy-failure-no-fallback",
    ],
    engines,
    browserTrustedCa:
      "not tested; requires disposable browser trust provisioning",
  };
  const i = process.argv.indexOf("--report");
  if (i >= 0)
    await writeFile(process.argv[i + 1]!, JSON.stringify(report, null, 2));
  console.log(JSON.stringify(report));
} finally {
  for (const socket of sockets) socket.destroy();
  proxy.close();
  await fixture.close();
  await rm(root, { recursive: true, force: true });
}
