import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

export const TRAFFIC_CANARY = "apex-traffic-fixture-secret";

export async function createTrafficFixture(tls = false) {
  const root = await mkdtemp(join(tmpdir(), "apex-traffic-fixture-"));
  const key = join(root, "key.pem");
  const cert = join(root, "cert.pem");
  let requests = 0;
  const received: Array<{
    method: string;
    path: string;
    body: string;
    header: string | null;
  }> = [];
  try {
    if (tls) {
      const config = join(root, "openssl.cnf");
      await writeFile(
        config,
        "[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=localhost\n[ext]\nsubjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,digitalSignature,keyEncipherment\n",
      );
      execFileSync(
        "openssl",
        [
          "req",
          "-x509",
          "-newkey",
          "rsa:2048",
          "-nodes",
          "-days",
          "1",
          "-keyout",
          key,
          "-out",
          cert,
          "-config",
          config,
        ],
        { stdio: "ignore" },
      );
    }
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      ...(tls
        ? { tls: { key: await readFile(key), cert: await readFile(cert) } }
        : {}),
      async fetch(request) {
        const url = new URL(request.url);
        if (url.pathname === "/stats")
          return Response.json({ requests, received });
        requests++;
        received.push({
          method: request.method,
          path: url.pathname,
          body: await request.text(),
          header: request.headers.get("x-apex-test"),
        });
        if (url.pathname === "/redirect")
          return Response.redirect(new URL("/api", url), 302);
        if (url.pathname === "/slow")
          await new Promise((resolve) => setTimeout(resolve, 500));
        const body =
          url.pathname === "/"
            ? '<html><body>Traffic fixture<script>fetch("/api").then(r=>r.text()).then(()=>document.body.dataset.ready="true");</script></body></html>'
            : JSON.stringify({
                ok: true,
                password: TRAFFIC_CANARY,
                value: "retained-response",
                padding: url.pathname === "/large" ? "x".repeat(300000) : "",
              });
        return new Response(body, {
          headers: {
            "content-type":
              url.pathname === "/" ? "text/html" : "application/json",
            "content-length": String(Buffer.byteLength(body)),
            "cache-control": "no-store",
          },
        });
      },
    });
    return {
      url: `${tls ? "https" : "http"}://127.0.0.1:${server.port}`,
      caFile: cert,
      received,
      requests: () => requests,
      async close() {
        server.stop(true);
        await rm(root, { recursive: true, force: true });
      },
    };
  } catch (error) {
    await rm(root, { recursive: true, force: true });
    throw error;
  }
}

if (import.meta.main) {
  const fixture = await createTrafficFixture(process.argv.includes("--tls"));
  console.log(JSON.stringify({ url: fixture.url, caFile: fixture.caFile }));
  for (const signal of ["SIGINT", "SIGTERM"] as const)
    process.once(signal, () => {
      void fixture.close().then(() => process.exit(0));
    });
}
