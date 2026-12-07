export const TRAFFIC_CANARY = "apex-traffic-fixture-secret";

export function createTrafficFixture() {
  const received: Array<{
    method: string;
    path: string;
    body: string;
    header: string | null;
  }> = [];
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      const url = new URL(request.url);
      received.push({
        method: request.method,
        path: url.pathname,
        body: await request.text(),
        header: request.headers.get("x-apex-test"),
      });
      const body =
        url.pathname === "/"
          ? '<html><body>Traffic fixture<script>fetch("/api").then(r=>r.text()).then(()=>document.body.dataset.ready="true");</script></body></html>'
          : JSON.stringify({
              ok: true,
              password: TRAFFIC_CANARY,
              value: "retained-response",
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
    url: `http://127.0.0.1:${server.port}`,
    received,
    requests: () => received.length,
    close: () => server.stop(true),
  };
}
