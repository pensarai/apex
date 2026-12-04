import { randomUUID } from "node:crypto";
import { constants } from "node:fs";
import { mkdir, open, rename, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import {
  digest,
  REDACTED,
  redactBody,
  redactHeaders,
  redactUrl,
  utf8Prefix,
} from "./redaction";
import type {
  TrafficBackend,
  TrafficInput,
  TrafficQuery,
  TrafficRead,
  TrafficRecord,
  TrafficReplay,
} from "./types";
import { TRAFFIC_LIMITS } from "./types";

interface CatalogEntry {
  id: string;
  owner: string;
  source: TrafficInput["source"];
  method: string;
  url: string;
  status?: number;
  resourceType?: string;
  sha256: string;
}

async function boundedFile(path: string, max: number): Promise<string> {
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const info = await handle.stat();
    if (!info.isFile() || info.size > max)
      throw new Error("Traffic artifact exceeds its limit or is not a file");
    const buffer = Buffer.alloc(Math.min(max + 1, info.size + 1));
    const { bytesRead } = await handle.read(buffer, 0, buffer.length, 0);
    if (bytesRead > max || bytesRead !== info.size)
      throw new Error("Traffic artifact changed during read");
    return buffer.subarray(0, bytesRead).toString("utf8");
  } finally {
    await handle.close();
  }
}

export class TrafficStore implements TrafficBackend {
  readonly directory: string;
  private health = "active";

  constructor(
    root: string,
    readonly owner: string,
    private readonly scrub: (text: string) => string = (text) => text,
    private readonly inScope: (url: string) => boolean = () => true,
  ) {
    if (!owner || owner.length > 128) throw new Error("Invalid traffic owner");
    this.directory = join(root, "traffic");
  }

  markGap(): void {
    this.health = "degraded: some browser exchanges were omitted";
  }

  private async catalog(): Promise<CatalogEntry[]> {
    try {
      const value = await boundedFile(
        join(this.directory, "index.jsonl"),
        32 * 1024 * 1024,
      );
      const lines = value.trim().split("\n").filter(Boolean);
      if (lines.length > TRAFFIC_LIMITS.records)
        throw new Error("Traffic index record limit exceeded");
      return lines.map((line) => JSON.parse(line) as CatalogEntry);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return [];
      throw error;
    }
  }

  async capture(input: TrafficInput): Promise<{ id?: string; state: string }> {
    try {
      if (!this.inScope(input.url)) return { state: "out-of-scope" };
      const record: TrafficRecord = {
        version: 1,
        id: randomUUID(),
        owner: this.owner,
        importedAt: new Date().toISOString(),
        source: input.source,
        method: utf8Prefix(input.method, 32),
        url: redactUrl(input.url, this.scrub),
        urlRedacted: false,
        requestHeaders: redactHeaders(input.requestHeaders ?? [], this.scrub),
        responseHeaders: redactHeaders(input.responseHeaders ?? [], this.scrub),
        requestBody: redactBody(
          input.requestBody,
          input.requestBodyState,
          input.requestHeaders ?? [],
          this.scrub,
        ),
        responseBody: redactBody(
          input.responseBody,
          input.responseBodyState,
          input.responseHeaders ?? [],
          this.scrub,
        ),
        status: input.status,
        resourceType: input.resourceType?.slice(0, 64),
        observedAt:
          input.observedAt && Number.isFinite(Date.parse(input.observedAt))
            ? new Date(input.observedAt).toISOString()
            : undefined,
        generation: input.generation?.slice(0, 128),
        replayOf: input.replayOf?.slice(0, 128),
        redirectOf: input.redirectOf?.slice(0, 128),
        sourceRef: input.sourceRef?.slice(0, 128),
        fidelity: input.fidelity && utf8Prefix(this.scrub(input.fidelity), 512),
      };
      record.urlRedacted =
        record.url !== input.url || input.urlInferred === true;
      const content = JSON.stringify(record);
      const entry: CatalogEntry = {
        id: record.id,
        owner: record.owner,
        source: record.source,
        method: record.method,
        url: record.url,
        status: record.status,
        resourceType: record.resourceType,
        sha256: digest(content),
      };
      const line = `${JSON.stringify(entry)}\n`;
      await mkdir(this.directory, { recursive: true, mode: 0o700 });
      const lock = join(this.directory, ".lock");
      let acquired = false;
      for (let i = 0; i < 40; i++) {
        try {
          await mkdir(lock);
          acquired = true;
          break;
        } catch (error) {
          if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
          await delay(25);
        }
      }
      if (!acquired)
        throw new Error("Traffic store is busy; capture was omitted");
      try {
        const quotaPath = join(this.directory, "quota.json");
        let quota = { bytes: 0, records: 0 };
        try {
          quota = JSON.parse(await boundedFile(quotaPath, 1024));
        } catch (error) {
          if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
        }
        if (
          !Number.isSafeInteger(quota.records) ||
          !Number.isSafeInteger(quota.bytes) ||
          quota.records < 0 ||
          quota.bytes < 0
        )
          throw new Error("Invalid traffic quota manifest");
        const bytes = Buffer.byteLength(content + line);
        if (
          quota.records >= TRAFFIC_LIMITS.records ||
          quota.bytes + bytes > TRAFFIC_LIMITS.retainedBytes
        )
          throw new Error("Traffic retention quota exhausted");
        // Reserve before writing: a crash may waste capacity but cannot exceed the run quota.
        await writeFile(
          `${quotaPath}.next`,
          JSON.stringify({
            bytes: quota.bytes + bytes,
            records: quota.records + 1,
          }),
          { mode: 0o600 },
        );
        await rename(`${quotaPath}.next`, quotaPath);
        await writeFile(join(this.directory, `${record.id}.json`), content, {
          mode: 0o600,
          flag: "wx",
        });
        const index = await open(
          join(this.directory, "index.jsonl"),
          constants.O_APPEND |
            constants.O_CREAT |
            constants.O_WRONLY |
            constants.O_NOFOLLOW,
          0o600,
        );
        try {
          await index.writeFile(line);
        } finally {
          await index.close();
        }
      } finally {
        await rm(lock, { recursive: true });
      }
      return { id: record.id, state: "retained" };
    } catch {
      this.health = "degraded: traffic could not be retained";
      return { state: this.health };
    }
  }

  async search(query: TrafficQuery) {
    if (
      (query.cursor !== undefined &&
        (!Number.isSafeInteger(query.cursor) || query.cursor < 0)) ||
      (query.limit !== undefined &&
        (!Number.isSafeInteger(query.limit) || query.limit < 1))
    )
      throw new Error("Invalid traffic pagination");
    const entries = await this.catalog();
    const rows: Omit<CatalogEntry, "owner" | "sha256">[] = [];
    let cursor = Math.max(0, query.cursor ?? 0);
    const limit = Math.min(20, Math.max(1, query.limit ?? 20));
    for (; cursor < entries.length; cursor++) {
      const entry = entries[cursor]!;
      if (
        entry.owner !== this.owner ||
        (query.url && !entry.url.includes(query.url)) ||
        (query.method && entry.method !== query.method) ||
        (query.status !== undefined && entry.status !== query.status) ||
        (query.source && entry.source !== query.source)
      )
        continue;
      if (
        !query.includeStatic &&
        entry.status &&
        entry.status < 400 &&
        /^(image|font|stylesheet|media|script)$/.test(entry.resourceType ?? "")
      )
        continue;
      const { owner: _owner, sha256: _sha, ...row } = entry;
      row.url = utf8Prefix(row.url, 512);
      if (
        Buffer.byteLength(JSON.stringify(rows)) +
          Buffer.byteLength(JSON.stringify(row)) >
        TRAFFIC_LIMITS.searchBytes - 256
      )
        break;
      rows.push(row);
      if (rows.length >= limit) {
        cursor++;
        break;
      }
    }
    return {
      rows,
      nextCursor: cursor < entries.length ? cursor : null,
      health: this.health,
    };
  }

  private async record(
    id: string,
  ): Promise<{ record: TrafficRecord; content: string; sha256: string }> {
    if (!/^[0-9a-f-]{36}$/.test(id))
      throw new Error("Invalid traffic reference");
    const entry = (await this.catalog()).find(
      (entry) => entry.id === id && entry.owner === this.owner,
    );
    if (!entry)
      throw new Error("Traffic reference is unavailable to this owner");
    const content = await boundedFile(
      join(this.directory, `${id}.json`),
      16 * TRAFFIC_LIMITS.bodyBytes,
    );
    if (digest(content) !== entry.sha256)
      throw new Error("Traffic artifact digest mismatch");
    const record = JSON.parse(content) as TrafficRecord;
    if (record.owner !== this.owner || record.id !== id)
      throw new Error("Traffic ownership mismatch");
    return { record, content, sha256: entry.sha256 };
  }

  async read(query: TrafficRead) {
    if (
      (query.offset !== undefined &&
        (!Number.isSafeInteger(query.offset) || query.offset < 0)) ||
      (query.bytes !== undefined &&
        (!Number.isSafeInteger(query.bytes) || query.bytes < 1))
    )
      throw new Error("Invalid traffic window");
    const { record, sha256 } = await this.record(query.id);
    const section = query.section ?? "metadata";
    const {
      requestBody,
      responseBody,
      requestHeaders,
      responseHeaders,
      ...metadata
    } = record;
    const text =
      section === "metadata"
        ? JSON.stringify({
            ...metadata,
            requestBody: { ...requestBody, text: undefined },
            responseBody: { ...responseBody, text: undefined },
          })
        : section === "requestBody"
          ? requestBody.text
          : section === "responseBody"
            ? responseBody.text
            : JSON.stringify(
                section === "requestHeaders" ? requestHeaders : responseHeaders,
              );
    const bytes = Buffer.from(text);
    let offset = Math.min(bytes.length, Math.max(0, query.offset ?? 0));
    while (offset < bytes.length && (bytes[offset]! & 0xc0) === 0x80) offset++;
    const budget = Math.min(
      TRAFFIC_LIMITS.windowBytes,
      Math.max(1, query.bytes ?? TRAFFIC_LIMITS.windowBytes),
    );
    let end = Math.min(bytes.length, offset + budget);
    while (end > offset && end < bytes.length && (bytes[end]! & 0xc0) === 0x80)
      end--;
    if (end === offset && offset < bytes.length) {
      end = Math.min(bytes.length, offset + 4);
      while (end < bytes.length && (bytes[end]! & 0xc0) === 0x80) end++;
    }
    let window = bytes.subarray(offset, end).toString("utf8");
    let result = {
      id: record.id,
      section,
      sha256,
      requestState: requestBody.state,
      responseState: responseBody.state,
      content: window,
      nextOffset:
        offset + Buffer.byteLength(window) < bytes.length
          ? offset + Buffer.byteLength(window)
          : null,
    };
    while (
      Buffer.byteLength(JSON.stringify(result)) > TRAFFIC_LIMITS.readBytes
    ) {
      window = utf8Prefix(window, Math.floor(Buffer.byteLength(window) / 2));
      result = {
        ...result,
        content: window,
        nextOffset: offset + Buffer.byteLength(window),
      };
    }
    return result;
  }

  async resolveRequest(
    id: string,
    replacement: {
      url?: string;
      body?: string;
      headers?: Record<string, string>;
    } = {},
  ): Promise<TrafficReplay> {
    const { record } = await this.record(id);
    if (!this.inScope(replacement.url ?? record.url))
      throw new Error("Traffic replay is outside current scope");
    if (record.urlRedacted && replacement.url === undefined)
      throw new Error("Captured URL changed during sanitization; supply url");
    if (
      record.requestBody.state !== "complete" &&
      replacement.body === undefined
    )
      throw new Error(
        "Captured request body is incomplete or redacted; supply body",
      );
    const headers: Record<string, string> = {};
    const seen = new Set<string>();
    const requiredHeaders: string[] = [];
    for (const { name, value } of record.requestHeaders) {
      const key = name.toLowerCase();
      if (
        [
          "host",
          "content-length",
          "connection",
          "transfer-encoding",
          "accept-encoding",
        ].includes(key) ||
        key.startsWith(":")
      )
        continue;
      if (seen.has(key) || key === "x-apex-capture-omitted")
        throw new Error("Captured headers cannot be replayed faithfully");
      seen.add(key);
      const supplied = Object.keys(replacement.headers ?? {}).find(
        (item) => item.toLowerCase() === key,
      );
      if (value.includes(REDACTED) || value.includes("[PROMPT_INJECTION:")) {
        if (!supplied) requiredHeaders.push(name);
      } else if (!supplied) headers[name] = value;
    }
    return {
      url: replacement.url ?? record.url,
      method: record.method,
      headers: { ...headers, ...replacement.headers },
      body: replacement.body ?? record.requestBody.text,
      replayOf: id,
      requiredHeaders,
    };
  }

  async snapshot(id: string) {
    const { content, sha256 } = await this.record(id);
    return { id, content, sha256 };
  }
}
