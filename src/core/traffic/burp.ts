import { randomUUID } from "node:crypto";
import { constants } from "node:fs";
import { open, rename, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { SaxesParser } from "saxes";
// Bun's bare undici shim lacks Agent cleanup; use the package entry point.
import { Agent, fetch as directFetch } from "undici/index.js";
import { withTrafficLock } from "./lock";
import { digest } from "./redaction";
import type { TrafficStore } from "./store";
import type { TrafficHeaders, TrafficInput } from "./types";

function parseMessage(text: string): {
  first: string;
  headers: TrafficHeaders;
  body: string;
} {
  const split = /\r?\n\r?\n/.exec(text);
  if (!split || split.index > 32768)
    throw new Error("Missing or oversized HTTP header block");
  const lines = text.slice(0, split.index).split(/\r?\n/);
  const first = lines.shift() ?? "";
  const headers = lines.map((line) => {
    const colon = line.indexOf(":");
    if (colon < 1 || /^[ \t]/.test(line))
      throw new Error("Unsupported HTTP header representation");
    return { name: line.slice(0, colon), value: line.slice(colon + 1).trim() };
  });
  return { first, headers, body: text.slice(split.index + split[0].length) };
}

export function normalizeBurpExchange(input: {
  request: string;
  response?: string;
  url?: string;
  origin?: string;
  time?: string;
  sourceRef: string;
  source: "burp-live" | "burp-xml";
}): TrafficInput {
  const request = parseMessage(input.request);
  const match = /^([A-Z]+) (\S+) HTTP\/[\d.]+$/.exec(request.first);
  if (!match) throw new Error("Unsupported Burp request line");
  const response =
    input.response && input.response !== "<no response>"
      ? parseMessage(input.response)
      : undefined;
  const target = match[2]!;
  const absolute = /^https?:\/\//.test(target);
  let url = input.url ?? (absolute ? target : undefined);
  if (!url && input.origin) {
    const origin = new URL(input.origin);
    const host = request.headers.find(
      (h) => h.name.toLowerCase() === "host",
    )?.value;
    if (host?.toLowerCase() !== origin.host.toLowerCase())
      throw new Error("Burp history lacks a matching HTTP service");
    url = new URL(target, origin).toString();
  }
  if (!url)
    throw new Error(
      "Burp history lacks scheme/port; use a selected XML export",
    );
  const requestPartial = input.request.includes("... (truncated)");
  const responsePartial = input.response?.includes("... (truncated)") ?? true;
  return {
    source: input.source,
    url,
    urlInferred: !input.url && !absolute,
    method: match[1]!,
    requestHeaders: request.headers,
    requestBody: request.body,
    requestBodyState: requestPartial ? "truncated" : "complete",
    responseHeaders: response?.headers,
    responseBody: response?.body,
    responseBodyState: !response
      ? "omitted"
      : responsePartial
        ? "truncated"
        : "complete",
    status: response
      ? Number(/^HTTP\/[\d.]+ (\d{3})/.exec(response.first)?.[1] ?? 0)
      : 0,
    observedAt: input.time,
    sourceRef: input.sourceRef,
    fidelity:
      input.source === "burp-live"
        ? "MCP text snapshot; no source ID/time/listener; fields may be truncated"
        : "Burp XML message representation; sanitized on import",
  };
}

export async function importBurpXml(
  path: string,
  store: TrafficStore,
  signal?: AbortSignal,
) {
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  let buffer: Buffer;
  try {
    const info = await handle.stat();
    if (!info.isFile() || info.size > 16 * 1024 * 1024)
      throw new Error("Burp XML must be a regular file of at most 16 MiB");
    buffer = Buffer.alloc(info.size + 1);
    const { bytesRead } = await handle.read(buffer, 0, buffer.length, 0);
    if (bytesRead !== info.size)
      throw new Error("Burp XML changed during read");
    buffer = buffer.subarray(0, bytesRead);
  } finally {
    await handle.close();
  }
  const sourceDigest = digest(buffer.toString("utf8"));
  const parser = new SaxesParser();
  let depth = 0;
  let field = "";
  let item: Record<string, string> | undefined;
  let encoded = new Set<string>();
  let itemBytes = 0;
  let ordinal = 0;
  let retained = 0;
  let omitted = 0;
  const pending: TrafficInput[] = [];
  parser.on("doctype", (value) => {
    if (/\b(?:SYSTEM|PUBLIC|ENTITY)\b/i.test(value))
      throw new Error("XML entities and external declarations are unsupported");
  });
  parser.on("opentag", (tag) => {
    depth++;
    if (depth > 4) throw new Error("Burp XML nesting limit exceeded");
    if (depth === 1 && tag.name !== "items")
      throw new Error("Expected Burp Save items XML");
    if (depth === 2 && tag.name === "item") {
      item = {};
      encoded = new Set();
      itemBytes = 0;
    }
    if (depth === 3 && item) {
      field = tag.name;
      if (Object.hasOwn(item, field))
        throw new Error("Duplicate Burp XML field");
      item[field] = "";
      if (tag.attributes.base64 === "true") encoded.add(field);
    }
  });
  const append = (text: string) => {
    if (!item || depth !== 3) return;
    itemBytes += Buffer.byteLength(text);
    if (itemBytes > 2 * 1024 * 1024)
      throw new Error("Burp XML item exceeds 2 MiB");
    item[field] += text;
  };
  parser.on("text", append);
  parser.on("cdata", append);
  parser.on("closetag", (tag) => {
    if (tag.name === "item" && depth === 2 && item) {
      if (++ordinal > 10_000) throw new Error("Burp XML item limit exceeded");
      const decode = (name: string) => {
        const text = item?.[name];
        if (text === undefined || !encoded.has(name)) return text;
        const compact = text.replace(/\s/g, "");
        if (
          !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(
            compact,
          )
        )
          throw new Error("Invalid base64 in Burp XML");
        const bytes = Buffer.from(compact, "base64");
        return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
      };
      try {
        pending.push(
          normalizeBurpExchange({
            source: "burp-xml",
            request: decode("request") ?? "",
            response: decode("response"),
            url: item.url,
            time: item.time,
            sourceRef: `${sourceDigest}:${ordinal}`,
          }),
        );
      } catch {
        omitted++;
      }
      item = undefined;
    }
    depth--;
  });
  try {
    const decoder = new TextDecoder("utf-8", { fatal: true });
    for (let offset = 0; offset < buffer.length; offset += 65536) {
      signal?.throwIfAborted();
      parser.write(
        decoder.decode(buffer.subarray(offset, offset + 65536), {
          stream: true,
        }),
      );
      for (const input of pending.splice(0)) {
        const result = await store.capture(input);
        if (result.id) retained++;
        else omitted++;
      }
    }
    parser.write(decoder.decode()).close();
  } catch {
    throw new Error(
      `Burp XML import failed after ${retained} retained and ${omitted} omitted items`,
    );
  }
  return { retained, omitted, sourceDigest };
}

export class BurpConnection {
  private readonly client = new Client({
    name: "apex-traffic",
    version: "1.0.0",
  });
  private connected = false;
  private readonly dispatcher = new Agent();

  constructor(private readonly endpoint: string) {}

  async connect() {
    if (this.connected) return;
    const url = new URL(this.endpoint);
    if (
      !/^https?:$/.test(url.protocol) ||
      url.username ||
      url.password ||
      url.hash
    )
      throw new Error("Invalid Burp MCP endpoint");
    const transport = new StreamableHTTPClientTransport(url, {
      fetch: async (input, init) => {
        const signal = init?.signal
          ? AbortSignal.any([init.signal, AbortSignal.timeout(10_000)])
          : AbortSignal.timeout(10_000);
        const response = await directFetch(
          input instanceof Request ? input.url : String(input),
          {
            ...init,
            signal,
            redirect: "error",
            dispatcher: this.dispatcher,
          } as Parameters<typeof directFetch>[1],
        );
        const reader = response.body?.getReader();
        if (!reader)
          return new Response(null, {
            status: response.status,
            statusText: response.statusText,
            headers: Object.fromEntries(response.headers),
          });
        let bytes = 0;
        const body = new ReadableStream<Uint8Array>({
          async pull(controller) {
            try {
              const chunk = await reader.read();
              if (chunk.done) {
                controller.close();
                reader.releaseLock();
                return;
              }
              bytes += chunk.value.byteLength;
              if (bytes > 256 * 1024)
                throw new Error("Burp MCP response exceeds transport limit");
              controller.enqueue(chunk.value);
            } catch (error) {
              await reader.cancel().catch(() => {});
              controller.error(error);
            }
          },
          async cancel() {
            await reader.cancel();
          },
        });
        return new Response(body, {
          status: response.status,
          statusText: response.statusText,
          headers: Object.fromEntries(response.headers),
        });
      },
    });
    try {
      await this.client.connect(transport);
      this.connected = true;
    } catch (error) {
      await transport.close();
      throw error;
    }
  }

  private async history(
    offset: number,
  ): Promise<{ fingerprint: string; text?: string } | undefined> {
    await this.connect();
    const result = await this.client.callTool(
      { name: "get_proxy_http_history", arguments: { count: 1, offset } },
      undefined,
      { timeout: 10_000 },
    );
    if (result.isError) throw new Error("Burp history unavailable");
    const text = (result.content as Array<{ type: string; text?: string }>)
      .filter((item) => item.type === "text")
      .map((item) => item.text ?? "")
      .join("");
    if (text === "Reached end of items") return undefined;
    return {
      fingerprint: digest(text),
      text: Buffer.byteLength(text) <= 32768 ? text : undefined,
    };
  }

  async sync(
    store: TrafficStore,
    options: { dedicatedProject: boolean; origin?: string; limit?: number },
  ) {
    if (!options.dedicatedProject)
      throw new Error(
        "Live Burp import requires a dedicated project; use selected XML for a shared project",
      );
    const key = digest(
      JSON.stringify([store.owner, this.endpoint, options.origin]),
    );
    const checkpointPath = join(store.directory, `burp-${key}.json`);
    return withTrafficLock(`${checkpointPath}.lock`, async () => {
      let checkpoint: {
        version: 1;
        offset: number;
        anchor?: string;
        generation: string;
      } = {
        version: 1,
        offset: 0,
        generation: randomUUID(),
      };
      try {
        const file = await open(
          checkpointPath,
          constants.O_RDONLY | constants.O_NOFOLLOW,
        );
        try {
          const info = await file.stat();
          if (!info.isFile() || info.size > 1024)
            throw new Error("Invalid Burp history checkpoint");
          const buffer = Buffer.alloc(1025);
          const { bytesRead } = await file.read(buffer, 0, buffer.length, 0);
          if (bytesRead !== info.size)
            throw new Error("Burp history checkpoint changed during read");
          const value = JSON.parse(
            buffer.subarray(0, bytesRead).toString("utf8"),
          );
          if (
            value?.version !== 1 ||
            !Number.isSafeInteger(value.offset) ||
            value.offset < 0 ||
            typeof value.generation !== "string" ||
            !/^[a-f0-9-]{36}$/.test(value.generation) ||
            (value.offset > 0 &&
              (typeof value.anchor !== "string" ||
                !/^[a-f0-9]{64}$/.test(value.anchor)))
          )
            throw new Error("Invalid Burp history checkpoint");
          checkpoint = value;
        } finally {
          await file.close();
        }
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      }
      const save = async () => {
        await writeFile(`${checkpointPath}.next`, JSON.stringify(checkpoint), {
          mode: 0o600,
        });
        await rename(`${checkpointPath}.next`, checkpointPath);
      };
      let gap = false;
      if (
        checkpoint.offset > 0 &&
        (await this.history(checkpoint.offset - 1))?.fingerprint !==
          checkpoint.anchor
      ) {
        checkpoint = { version: 1, offset: 0, generation: randomUUID() };
        gap = true;
        await save();
      }
      let retained = 0;
      let omitted = 0;
      for (let i = 0; i < Math.min(options.limit ?? 20, 20); i++) {
        const item = await this.history(checkpoint.offset);
        if (item === undefined) break;
        try {
          if (item.text === undefined)
            throw new Error("Oversized Burp history item");
          const value: unknown = JSON.parse(item.text);
          if (
            !value ||
            typeof value !== "object" ||
            !("request" in value) ||
            typeof value.request !== "string"
          )
            throw new Error("Unsupported Burp history schema");
          const input = normalizeBurpExchange({
            request: value.request,
            response:
              "response" in value && typeof value.response === "string"
                ? value.response
                : undefined,
            origin: options.origin,
            source: "burp-live",
            sourceRef: `${checkpoint.generation}:${checkpoint.offset}`,
          });
          const result = await store.capture({
            ...input,
            generation: checkpoint.generation,
          });
          if (result.id) retained++;
          else omitted++;
        } catch {
          omitted++;
        }
        checkpoint.anchor = item.fingerprint;
        checkpoint.offset++;
        await save();
      }
      return { retained, omitted, gap, nextOffset: checkpoint.offset };
    });
  }

  async sendToRepeater(store: TrafficStore, id: string) {
    const request = await store.resolveRequest(id);
    if (request.requiredHeaders?.length)
      throw new Error("Repeater handoff requires unredacted headers");
    const url = new URL(request.url);
    const content = `${request.method} ${url.pathname}${url.search} HTTP/1.1\r\nHost: ${url.host}\r\n${Object.entries(
      request.headers,
    )
      .map(([name, value]) => `${name}: ${value}\r\n`)
      .join(
        "",
      )}Content-Length: ${Buffer.byteLength(request.body ?? "")}\r\n\r\n${request.body ?? ""}`;
    await this.connect();
    const result = await this.client.callTool(
      {
        name: "create_repeater_tab",
        arguments: {
          content,
          targetHostname: url.hostname,
          targetPort: Number(
            url.port || (url.protocol === "https:" ? 443 : 80),
          ),
          usesHttps: url.protocol === "https:",
          tabName: `Apex ${id.slice(0, 8)}`,
        },
      },
      undefined,
      { timeout: 10_000 },
    );
    if (result.isError) throw new Error("Burp Repeater handoff failed");
    return { prepared: true, sent: false, id };
  }

  async close() {
    this.connected = false;
    try {
      await this.client.close();
    } finally {
      await this.dispatcher.destroy();
    }
  }
}
