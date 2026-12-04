import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { connect, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { trafficCommandEnv } from "../src/core/traffic";
import { createTrafficFixture } from "./traffic-fixture";

const root = await mkdtemp(join(tmpdir(), "apex-traffic-scanners-"));
const fixture = await createTrafficFixture(true);
let requests = 0;
let tunnels = 0;
const sockets = new Set<Socket>();
const proxy = createServer((_request, response) => {
  requests++;
  response
    .writeHead(200, { "content-type": "text/plain" })
    .end("apex-traffic-probe");
});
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
async function closeProxy() {
  for (const socket of sockets) socket.destroy();
  if (proxy.listening)
    await new Promise<void>((resolve) => proxy.close(() => resolve()));
}
const url = "http://unresolvable.apex.invalid";
const proxyUrl = `http://127.0.0.1:${address.port}`;
const env = {
  ...process.env,
  ...trafficCommandEnv({
    enabled: true,
    proxy: { url: proxyUrl, commands: true, browserIgnoreHTTPSErrors: false },
  }),
};
async function execute(argv: string[], caFile?: string) {
  const process = Bun.spawn(argv, {
    env: {
      ...env,
      ...trafficCommandEnv({
        enabled: true,
        proxy: {
          url: proxyUrl,
          commands: true,
          browserIgnoreHTTPSErrors: false,
          caFile,
        },
      }),
    },
    cwd: root,
    stdout: "pipe",
    stderr: "pipe",
  });
  const timer = setTimeout(() => process.kill(), 15000);
  try {
    const [stdout, stderr, exit] = await Promise.all([
      new Response(process.stdout).text(),
      new Response(process.stderr).text(),
      process.exited,
    ]);
    return { exit, output: stdout + stderr };
  } finally {
    clearTimeout(timer);
    if (process.exitCode === null) process.kill();
  }
}
try {
  const wordlist = join(root, "words.txt");
  await writeFile(wordlist, "probe\n");
  const template = join(root, "probe.yaml");
  await writeFile(
    template,
    "id: apex-traffic-probe\ninfo:\n  name: Local proxy fixture\n  author: apex\n  severity: info\nhttp:\n  - method: GET\n    path:\n      - '{{BaseURL}}/probe'\n    matchers:\n      - type: word\n        words: ['apex-traffic-probe']\n",
  );
  const config = join(root, "empty.yaml");
  await writeFile(config, "{}\n");
  const profiles = [
    {
      tool: "curl",
      version: ["--version"],
      args: ["--max-time", "5", "-sS", url + "/probe"],
      explicit: ["--proxy", proxyUrl],
    },
    {
      tool: "ffuf",
      version: ["-V"],
      args: [
        "-u",
        url + "/FUZZ",
        "-w",
        wordlist,
        "-noninteractive",
        "-maxtime",
        "5",
        "-timeout",
        "2",
        "-rate",
        "1",
        "-s",
      ],
      explicit: ["-x", proxyUrl],
    },
    {
      tool: "nuclei",
      version: ["-version"],
      args: [
        "-u",
        url,
        "-t",
        template,
        "-config",
        config,
        "-duc",
        "-ni",
        "-nh",
        "-timeout",
        "2",
        "-retries",
        "0",
        "-silent",
        "-nc",
      ],
      explicit: ["-proxy", proxyUrl],
    },
  ];
  const results = [];
  for (const profile of profiles) {
    const binary = Bun.which(profile.tool);
    if (!binary) {
      results.push({
        tool: profile.tool,
        status: "not-run",
        reason: "binary unavailable",
      });
      continue;
    }
    const version = (await execute([binary, ...profile.version])).output.split(
      "\n",
    )[0];
    const before = requests;
    await execute([binary, ...profile.args]);
    const environmentProxy = requests > before;
    const explicitBefore = requests;
    const explicit = await execute([
      binary,
      ...profile.args,
      ...profile.explicit,
    ]);
    assert(
      requests > explicitBefore,
      `${profile.tool} explicit proxy did not reach fixture: ${explicit.output.slice(-1000)}`,
    );
    const tlsArgs = profile.args.map((arg) => arg.replace(url, fixture.url));
    const untrustedBefore = fixture.requests();
    const tunnelBefore = tunnels;
    await execute([binary, ...tlsArgs, ...profile.explicit]);
    assert(tunnels > tunnelBefore, `${profile.tool} bypassed the HTTPS proxy`);
    const acceptsWithoutCa = fixture.requests() > untrustedBefore;
    if (profile.tool === "curl")
      assert.equal(
        acceptsWithoutCa,
        false,
        "curl accepted an untrusted certificate",
      );
    const trustedBefore = fixture.requests();
    const trusted = await execute(
      [binary, ...tlsArgs, ...profile.explicit],
      fixture.caFile,
    );
    assert(
      fixture.requests() > trustedBefore,
      `${profile.tool} HTTPS with configured CA failed: ${trusted.output.slice(-1000)}`,
    );
    results.push({
      tool: profile.tool,
      version,
      status: "passed",
      environmentProxy,
      explicitProxy: true,
      tls: { acceptsWithoutCa, acceptsWithConfiguredCa: true },
    });
  }
  await closeProxy();
  for (const profile of profiles) {
    const binary = Bun.which(profile.tool);
    if (!binary) continue;
    const before = fixture.requests();
    await execute(
      [
        binary,
        ...profile.args.map((arg) => arg.replace(url, fixture.url)),
        ...profile.explicit,
      ],
      fixture.caFile,
    );
    assert.equal(
      fixture.requests(),
      before,
      `${profile.tool} fell back to direct origin after proxy failure`,
    );
  }
  const report = {
    status: results.some((item) => item.status === "not-run")
      ? "partial"
      : "passed",
    results,
    coverage:
      "HTTP/HTTPS proxy routing, configured CA behavior, and no direct fallback after proxy failure. Acceptance without a CA does not establish certificate validation.",
    proxyFailureNoFallback: results
      .filter((item) => item.status === "passed")
      .map((item) => item.tool),
  };
  const i = process.argv.indexOf("--report");
  if (i >= 0)
    await writeFile(process.argv[i + 1]!, JSON.stringify(report, null, 2));
  console.log(JSON.stringify(report));
  if (report.status === "partial") process.exitCode = 2;
} finally {
  await closeProxy();
  await fixture.close();
  await rm(root, { recursive: true, force: true });
}
