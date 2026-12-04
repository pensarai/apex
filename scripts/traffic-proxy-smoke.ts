import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ToolContext } from "../src/core/agents/offSecAgent/tools/types";
import { LocalBackends } from "../src/core/tools/backends/local";
import { trafficCommandEnv } from "../src/core/traffic";

const root = await mkdtemp(join(tmpdir(), "apex-proxy-smoke-"));
let proxied = 0;
const proxy = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  fetch() {
    proxied++;
    return new Response("proxied");
  },
});
const proxyUrl = `http://127.0.0.1:${proxy.port}`;
const traffic = {
  enabled: true,
  proxy: { url: proxyUrl, commands: true, browserIgnoreHTTPSErrors: false },
};
const ctx = {
  session: {
    rootPath: root,
    logsPath: join(root, "logs"),
    targets: ["http://unresolvable.apex.invalid"],
    config: { traffic },
  },
  agentCwd: root,
} as ToolContext;
try {
  const result = await LocalBackends(ctx).http.request(
    { url: "http://unresolvable.apex.invalid/api" },
    { timeoutMs: 3000 },
  );
  if (result.body !== "proxied" || proxied !== 1)
    throw new Error(`Native proxy failed: ${JSON.stringify(result)}`);
  const curl = Bun.spawn(
    ["curl", "--max-time", "3", "-sS", "http://unresolvable.apex.invalid/api"],
    {
      env: { ...process.env, ...trafficCommandEnv(traffic) },
      stdout: "pipe",
      stderr: "pipe",
    },
  );
  try {
    const output = await new Response(curl.stdout).text();
    if (
      (await curl.exited) !== 0 ||
      output !== "proxied" ||
      Number(proxied) !== 2
    )
      throw new Error("Command proxy failed");
  } finally {
    if (curl.exitCode === null) curl.kill();
  }
  proxy.stop(true);
  const failed = await LocalBackends(ctx).http.request(
    { url: "http://unresolvable.apex.invalid/api" },
    { timeoutMs: 1000 },
  );
  if (failed.success || Number(proxied) !== 2)
    throw new Error("Failed proxy was not surfaced");
  console.log(
    JSON.stringify({
      nativeHttp: true,
      curl: true,
      proxyFailureSurfaced: true,
    }),
  );
} finally {
  proxy.stop(true);
  await rm(root, { recursive: true, force: true });
}
