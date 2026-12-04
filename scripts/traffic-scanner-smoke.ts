import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { trafficCommandEnv } from "../src/core/traffic";

const root = await mkdtemp(join(tmpdir(), "apex-traffic-scanners-"));
let requests = 0;
const proxy = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  fetch() {
    requests++;
    return new Response("apex-traffic-probe", {
      headers: { "content-type": "text/plain" },
    });
  },
});
const url = "http://unresolvable.apex.invalid";
const proxyUrl = `http://127.0.0.1:${proxy.port}`;
const env = {
  ...process.env,
  ...trafficCommandEnv({
    enabled: true,
    proxy: { url: proxyUrl, commands: true, browserIgnoreHTTPSErrors: false },
  }),
};
async function execute(argv: string[]) {
  const process = Bun.spawn(argv, {
    env,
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
    results.push({
      tool: profile.tool,
      version,
      status: "passed",
      environmentProxy,
      explicitProxy: true,
    });
  }
  const report = {
    status: results.some((item) => item.status === "not-run")
      ? "partial"
      : "passed",
    results,
    coverage:
      "HTTP proxy routing only; scanner TLS trust is not established by this fixture",
  };
  const i = process.argv.indexOf("--report");
  if (i >= 0)
    await writeFile(process.argv[i + 1]!, JSON.stringify(report, null, 2));
  console.log(JSON.stringify(report));
  if (report.status === "partial") process.exitCode = 2;
} finally {
  proxy.stop(true);
  await rm(root, { recursive: true, force: true });
}
