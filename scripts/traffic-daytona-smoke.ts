import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { Daytona, Image } from "@daytona/sdk";
import type { UnifiedSandbox } from "../src/core/agents/offSecAgent/tools/sandbox";
import { SandboxBrowserBackend } from "../src/core/agents/offSecAgent/tools/sandboxPlaywright";
import type { ToolContext } from "../src/core/agents/offSecAgent/tools/types";
import { LocalBackends } from "../src/core/tools/backends/local";
import { localTraffic } from "../src/core/tools/backends/traffic";

const docker = process.argv.includes("--docker");
if (!docker && !process.env.DAYTONA_API_KEY) {
  console.error(
    JSON.stringify({
      status: "not-run",
      reason: "DAYTONA_API_KEY is required",
    }),
  );
  process.exit(2);
}
const revision = execFileSync("git", ["rev-parse", "HEAD"], {
  encoding: "utf8",
}).trim();
assert.equal(
  execFileSync("git", ["status", "--porcelain"], { encoding: "utf8" }).trim(),
  "",
  "Commit the tested source before running the sandbox test",
);
const root = await mkdtemp(join(tmpdir(), "apex-traffic-daytona-"));
interface TestSandbox {
  id: string;
  fs: {
    uploadFile(content: Buffer, path: string): Promise<unknown>;
    downloadFile(path: string): Promise<Buffer>;
  };
  process: {
    executeCommand(
      command: string,
      cwd?: string,
      env?: Record<string, string>,
      timeout?: number,
    ): Promise<{ result?: string; exitCode?: number }>;
  };
  delete(): Promise<unknown>;
}
async function dockerCommand(args: string[], input?: Buffer, timeout = 60) {
  const process = Bun.spawn(["docker", ...args], {
    stdin: input ? input : "ignore",
    stdout: "pipe",
    stderr: "pipe",
    timeout: timeout * 1000,
  });
  try {
    const [output, error, exitCode] = await Promise.all([
      new Response(process.stdout).arrayBuffer(),
      new Response(process.stderr).text(),
      process.exited,
    ]);
    return { output: Buffer.from(output), error, exitCode };
  } finally {
    if (process.exitCode === null) process.kill();
  }
}
let sandbox: TestSandbox | undefined;
try {
  console.log("Creating disposable traffic-test sandbox");
  if (docker) {
    const created = await dockerCommand([
      "run",
      "--rm",
      "-d",
      "--cpus",
      "4",
      "--memory",
      "8g",
      "apex-traffic-test:local",
      "sleep",
      "infinity",
    ]);
    assert.equal(created.exitCode, 0, created.error);
    const id = created.output.toString().trim();
    sandbox = {
      id,
      fs: {
        async uploadFile(content, path) {
          const result = await dockerCommand(
            ["exec", "-i", id, "sh", "-c", 'cat > "$1"', "sh", path],
            content,
          );
          assert.equal(result.exitCode, 0, result.error);
        },
        async downloadFile(path) {
          const result = await dockerCommand(["exec", id, "cat", path]);
          assert.equal(result.exitCode, 0, result.error);
          return result.output;
        },
      },
      process: {
        async executeCommand(command, cwd, env, timeout) {
          const result = await dockerCommand(
            [
              "exec",
              ...(cwd ? ["-w", cwd] : []),
              ...Object.entries(env ?? {}).flatMap(([key, value]) => [
                "-e",
                `${key}=${value}`,
              ]),
              id,
              "sh",
              "-c",
              command,
            ],
            undefined,
            timeout,
          );
          return {
            result: result.output.toString() + result.error,
            exitCode: result.exitCode,
          };
        },
      },
      async delete() {
        const result = await dockerCommand(["rm", "-f", id]);
        assert.equal(result.exitCode, 0, result.error);
      },
    };
  } else {
    const client = new Daytona({
      apiKey: process.env.DAYTONA_API_KEY,
      ...(process.env.DAYTONA_ORG_ID
        ? { organizationId: process.env.DAYTONA_ORG_ID }
        : {}),
    });
    sandbox = await client.create(
      {
        image: Image.fromDockerfile(
          resolve("scripts/offsec-mcp-camoufox.Dockerfile"),
        ),
        language: "typescript",
        resources: { cpu: 4, memory: 8, disk: 10 },
        public: false,
        networkBlockAll: false,
        autoStopInterval: 15,
      },
      {
        timeout: 900,
        onSnapshotCreateLogs: (text) => process.stdout.write(text),
      },
    );
  }
  const active = sandbox;
  const unified: UnifiedSandbox = {
    type: "linux",
    async execute(command, options) {
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        const result = await Promise.race([
          active.process.executeCommand(
            command,
            options?.cwd,
            options?.envVars,
            options?.timeout ?? 60,
          ),
          new Promise<never>((_, reject) => {
            timer = setTimeout(
              () => reject(new Error("Sandbox client deadline exceeded")),
              ((options?.timeout ?? 60) + 15) * 1000,
            );
          }),
        ]);
        return {
          stdout: result.result ?? "",
          stderr: "",
          exitCode: result.exitCode ?? 0,
          success: (result.exitCode ?? 0) === 0,
        };
      } finally {
        clearTimeout(timer);
      }
    },
  };
  async function run(command: string, timeout = 60) {
    const result = await unified.execute(command, { timeout });
    assert(result.success, result.stdout.slice(-4000));
    return result.stdout;
  }
  const archive = execFileSync("git", ["archive", "--format=tar", revision], {
    maxBuffer: 128 * 1024 * 1024,
  });
  const sha256 = createHash("sha256").update(archive).digest("hex");
  await active.fs.uploadFile(archive, "/tmp/apex-traffic-source.tar");
  await run(
    `test "$(sha256sum /tmp/apex-traffic-source.tar | cut -d ' ' -f1)" = '${sha256}' && mkdir -p /app/apex && tar -xf /tmp/apex-traffic-source.tar -C /app/apex && cd /app/apex && bun install --frozen-lockfile`,
    300,
  );
  const fixtureScript = `const http=require('http');let requests=0,proxied=0;const server=http.createServer((req,res)=>{if(req.url==='/stats'){res.end(JSON.stringify({requests,proxied}));return;}requests++;const body=req.url==='/'?'<html><body>fixture</body></html>':JSON.stringify({ok:true,password:'daytona-fixture-secret',padding:req.url==='/large'?'x'.repeat(200000):''});req.resume();res.writeHead(200,{'content-type':req.url==='/'?'text/html':'application/json','content-length':Buffer.byteLength(body)});res.end(body)});server.listen(18081,'127.0.0.1');const proxy=http.createServer((req,res)=>{proxied++;const url=new URL(req.url);if(url.hostname!=='127.0.0.1'||url.port!=='18081'){res.writeHead(403).end();return;}const out=http.request(url,{method:req.method,headers:req.headers},r=>{res.writeHead(r.statusCode,r.headers);r.pipe(res)});out.on('error',()=>res.writeHead(502).end());req.pipe(out)});proxy.listen(18082,'127.0.0.1');`;
  await active.fs.uploadFile(
    Buffer.from(fixtureScript),
    "/tmp/traffic-fixture.cjs",
  );
  await run(
    "nohup node /tmp/traffic-fixture.cjs >/tmp/traffic-fixture.log 2>&1 </dev/null &",
  );
  await run(
    "mkdir -p /opt/sandbox-playwright && ln -s /app/apex/node_modules /opt/sandbox-playwright/node_modules && ln -s /root/.cache/camoufox /opt/camoufox",
  );
  const target = "http://127.0.0.1:18081";
  const ctx = {
    session: {
      id: "traffic-daytona",
      rootPath: root,
      logsPath: join(root, "logs"),
      targets: [target],
      config: {
        traffic: {
          enabled: true,
          proxy: {
            url: "http://127.0.0.1:18082",
            commands: true,
            browserIgnoreHTTPSErrors: false,
          },
        },
      },
    },
    agentCwd: root,
    target,
    sandbox: unified,
    secretValues: ["daytona-fixture-secret"],
  } as unknown as ToolContext;
  const store = localTraffic(ctx);
  assert(store);
  const browser = SandboxBrowserBackend(ctx);
  const nav = await browser.navigate(target);
  assert(nav.success, JSON.stringify(nav));
  const evaluated = await browser.evaluate({
    script:
      "async () => { for(let i=0;i<140;i++) { await fetch('/api?i='+i).then(r=>r.text()); await new Promise(r=>setTimeout(r,5)); } return 'completed'; }",
  });
  assert(evaluated.success, JSON.stringify(evaluated));
  assert.equal(
    JSON.stringify(evaluated).includes("daytona-fixture-secret"),
    false,
  );
  assert.equal(JSON.stringify(evaluated).includes("__APEX_TRAFFIC_"), false);
  assert(
    (await store.search({})).health.includes("degraded"),
    "Transfer overflow was not reported",
  );
  const rows = await store.search({ url: "/api" });
  const first = rows.rows[0];
  assert(first, "Sandbox XHR missing");
  const body = await store.read({
    id: first.id,
    section: "responseBody",
  });
  assert(body.content.includes("[REDACTED]"));
  const http = await LocalBackends(ctx).http.request({
    url: `${target}/api`,
    method: "POST",
    body: "sandbox-post",
  });
  assert(http.success, JSON.stringify(http));
  assert(http.traffic?.id, "Sandbox curl was not captured");
  const counts = JSON.parse(await run("curl -sS http://127.0.0.1:18081/stats"));
  assert(counts.proxied >= 140, "Classic browser bypassed sandbox proxy");
  const failedEvaluation = await browser.evaluate({
    script: "() => { throw new Error('fixture failure'); }",
  });
  assert.equal(failedEvaluation.success, false);
  assert(
    (await browser.navigate(target)).success,
    "Browser did not recover after error",
  );
  const byteOverflow = await browser.evaluate({
    script:
      "async () => { for(let i=0;i<6;i++) { await fetch('/large').then(r=>r.text()); await new Promise(r=>setTimeout(r,30)); } return 'completed'; }",
  });
  assert(byteOverflow.success, JSON.stringify(byteOverflow));
  assert.equal(
    (byteOverflow as unknown as { traffic: { state: string } }).traffic.state,
    "partial",
  );
  const mcpOutput = await run(
    `cd /app/apex && APEX_TEST_REVISION='${revision}' bun scripts/traffic-browser-smoke.ts camoufox --requests 1000 --report /tmp/traffic-mcp-report.json`,
    240,
  );
  const mcp = JSON.parse(
    (await active.fs.downloadFile("/tmp/traffic-mcp-report.json")).toString(),
  );
  assert.equal(mcp.revision, revision);
  assert.equal(mcp.status, "passed");
  const report = {
    status: "passed",
    provider: docker ? "docker" : "daytona",
    revision,
    sourceArchiveSha256: sha256,
    sandbox: active.id,
    checks: [
      "classic-browser",
      "private-transfer",
      "redaction",
      "record-overflow",
      "byte-overflow",
      "sandbox-curl",
      "mcp-browser-1000-requests",
    ],
    mcp,
  };
  const i = process.argv.indexOf("--report");
  if (i >= 0)
    await writeFile(process.argv[i + 1]!, JSON.stringify(report, null, 2));
  console.log(mcpOutput.slice(-1500));
  console.log(JSON.stringify(report));
} catch (error) {
  const report = {
    status: sandbox ? "failed" : "not-run",
    provider: docker ? "docker" : "daytona",
    revision,
    reason: error instanceof Error ? error.message : "Sandbox test failed",
    phase: sandbox ? "sandbox-checks" : "provisioning",
  };
  const i = process.argv.indexOf("--report");
  if (i >= 0)
    await writeFile(process.argv[i + 1]!, JSON.stringify(report, null, 2));
  console.error(JSON.stringify(report));
  process.exitCode = sandbox ? 1 : 2;
} finally {
  try {
    await sandbox?.delete();
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}
