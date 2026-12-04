import { randomUUID } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { TrafficConfig, TrafficInput } from "./types";

export interface BrowserTrafficOptions {
  capture(input: TrafficInput): Promise<unknown>;
  proxy?: TrafficConfig["proxy"];
  onGap?: () => void;
}

// Runs in the Node MCP process, so it must remain self-contained when serialized.
export function browserObserverSource(generation: string): string {
  return `async function install(context, emit) {
    if (context.__apexTraffic) return;
    const effective = new WeakMap();
    const pending = new Set();
    let dropped = 0;
    context.__apexTraffic = { effective, pending, get dropped() { return dropped; } };
    async function record(request, failed) {
      const headers = await request.headersArray();
      const response = failed ? null : await request.response();
      const responseHeaders = response ? await response.headersArray() : [];
      const length = Number(responseHeaders.find(h => h.name.toLowerCase() === 'content-length')?.value ?? NaN);
      const encoded = responseHeaders.some(h => h.name.toLowerCase() === 'content-encoding' && h.value !== 'identity');
      const mime = responseHeaders.find(h => h.name.toLowerCase() === 'content-type')?.value ?? '';
      let responseBody;
      let responseBodyState = 'omitted';
      if (response && !encoded && Number.isFinite(length) && length >= 0 && length <= 262144 && /json|text|javascript|xml/.test(mime) && !/event-stream/.test(mime)) {
        try {
          const buffer = await response.body();
          responseBody = buffer.subarray(0, 262144).toString('utf8');
          responseBodyState = buffer.length <= 262144 ? 'complete' : 'truncated';
        } catch { responseBodyState = 'omitted'; }
      }
      const rawBody = request.postData();
      const requestBody = rawBody == null ? '' : Buffer.byteLength(rawBody) <= 262144 ? rawBody : undefined;
      const outgoing = effective.get(request);
      await emit({ source: 'browser', url: request.url(), method: request.method(),
        requestHeaders: outgoing ? Object.entries(outgoing).map(([name,value]) => ({name,value})) : headers,
        requestBody, requestBodyState: requestBody === undefined ? 'omitted' : 'complete',
        responseHeaders, responseBody, responseBodyState,
        status: response?.status() ?? 0, resourceType: request.resourceType(),
        observedAt: new Date().toISOString(), generation: ${JSON.stringify(generation)},
        fidelity: outgoing ? 'Effective routed headers; decoded text' : 'Browser-visible headers; decoded text'
      });
    }
    const observe = (request, failed) => {
      if (pending.size >= 4) { dropped++; return; }
      const work = record(request, failed).catch(() => { dropped++; }).finally(() => { pending.delete(work); if (pending.size === 0 && dropped > 0) void emit({source:'health', generation: ${JSON.stringify(generation)}, dropped}).catch(() => {}); });
      pending.add(work);
    };
    context.on('requestfinished', request => observe(request, false));
    context.on('requestfailed', request => observe(request, true));
  }`;
}

export async function createBrowserCapture(options: BrowserTrafficOptions) {
  const generation = randomUUID();
  const token = randomUUID();
  let active = 0;
  let dropped = 0;
  const server = createServer(async (request, response) => {
    if (
      request.method !== "POST" ||
      request.headers.authorization !== `Bearer ${token}` ||
      active >= 4
    ) {
      response.writeHead(403).end();
      request.resume();
      return;
    }
    active++;
    try {
      const chunks: Buffer[] = [];
      let bytes = 0;
      for await (const chunk of request) {
        bytes += chunk.length;
        if (bytes > 4 * 1024 * 1024)
          throw new Error("Browser capture transport limit");
        chunks.push(Buffer.from(chunk));
      }
      const input = JSON.parse(
        Buffer.concat(chunks).toString("utf8"),
      ) as TrafficInput;
      if (
        (input as { source: string }).source === "health" &&
        input.generation === generation
      ) {
        options.onGap?.();
        response.writeHead(200).end("{}");
        return;
      }
      if (input.source !== "browser" || input.generation !== generation)
        throw new Error("Unexpected browser producer");
      const result = await options.capture(input);
      if (
        result &&
        typeof result === "object" &&
        "state" in result &&
        result.state !== "retained" &&
        result.state !== "out-of-scope"
      ) {
        dropped++;
        options.onGap?.();
      }
      response
        .writeHead(200, { "content-type": "application/json" })
        .end(JSON.stringify(result ?? {}));
    } catch {
      dropped++;
      options.onGap?.();
      response.writeHead(400).end();
    } finally {
      active--;
    }
  });
  server.requestTimeout = 5000;
  server.headersTimeout = 5000;
  const directory = await mkdtemp(join(tmpdir(), "apex-traffic-browser-"));
  try {
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", resolve);
    });
    server.unref();
    const address = server.address();
    if (!address || typeof address === "string")
      throw new Error("Browser capture listener unavailable");
    const path = join(directory, "observer.cjs");
    await writeFile(
      path,
      `const http = require('node:http');
const install = ${browserObserverSource(generation)};
module.exports.default = async ({page}) => install(page.context(), input => new Promise((resolve, reject) => {
  const data = JSON.stringify(input);
  const req = http.request({host:'127.0.0.1', port:${address.port}, path:'/', method:'POST', headers:{authorization:${JSON.stringify(`Bearer ${token}`)}, 'content-type':'application/json', 'content-length':Buffer.byteLength(data)}}, res => {
    res.resume(); res.on('end', () => res.statusCode === 200 ? resolve() : reject(new Error('Capture rejected')));
  });
  req.on('error', reject); req.setTimeout(5000, () => req.destroy(new Error('Capture timeout'))); req.end(data);
}));`,
      { mode: 0o600 },
    );
    return {
      path,
      generation,
      health: () => ({ dropped }),
      async close() {
        if (active > 0) options.onGap?.();
        server.closeAllConnections();
        server.close();
        await rm(directory, { recursive: true, force: true });
      },
    };
  } catch (error) {
    server.closeAllConnections();
    server.close();
    await rm(directory, { recursive: true, force: true });
    throw error;
  }
}
