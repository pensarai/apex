import { createHash } from "node:crypto";
import type { TrafficBody, TrafficBodyState, TrafficHeaders } from "./types";
import { TRAFFIC_LIMITS } from "./types";

const sensitive =
  /^(authorization|proxy-authorization|cookie|set-cookie|.*(?:password|passwd|secret|token|api[-_]?key|csrf|session).*)$/i;
export const REDACTED = "[REDACTED]";

export function digest(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

export function utf8Prefix(text: string, bytes: number): string {
  const buffer = Buffer.from(text);
  if (buffer.length <= bytes) return text;
  let end = Math.max(0, bytes);
  while (end > 0 && (buffer[end]! & 0xc0) === 0x80) end--;
  return buffer.subarray(0, end).toString("utf8");
}

export function redactHeaders(
  headers: TrafficHeaders,
  scrub: (text: string) => string,
): TrafficHeaders {
  let remaining: number = TRAFFIC_LIMITS.headersBytes;
  const result: TrafficHeaders = [];
  for (const header of headers.slice(0, 100)) {
    const name = utf8Prefix(header.name, 128);
    if (name !== header.name) {
      result.push({
        name: "x-apex-capture-omitted",
        value: "header name limit",
      });
      continue;
    }
    const value = sensitive.test(name) ? REDACTED : scrub(header.value);
    const bytes = Buffer.byteLength(name + value);
    if (bytes > remaining) {
      result.push({ name: "x-apex-capture-omitted", value: "header limit" });
      break;
    }
    remaining -= bytes;
    result.push({ name, value });
  }
  if (headers.length > 100)
    result.push({
      name: "x-apex-capture-omitted",
      value: "header count limit",
    });
  return result;
}

export function redactUrl(
  value: string,
  scrub: (text: string) => string,
): string {
  const url = new URL(value);
  if (!/^https?:$/.test(url.protocol))
    throw new Error("Traffic requires an HTTP(S) URL");
  url.username = "";
  url.password = "";
  url.hash = "";
  try {
    const decoded = decodeURIComponent(url.pathname);
    const sanitized = scrub(decoded);
    if (sanitized !== decoded)
      url.pathname = sanitized.split("/").map(encodeURIComponent).join("/");
  } catch {
    // An undecodable path cannot be checked for encoded credentials.
    url.pathname = `/${encodeURIComponent(REDACTED)}`;
  }
  const query = redactParameters(url.searchParams, scrub);
  if (query !== undefined) url.search = query;
  return utf8Prefix(scrub(url.toString()), 2048);
}

function redactParameters(
  params: URLSearchParams,
  scrub: (text: string) => string,
): string | undefined {
  let changed = false;
  const sanitized = new URLSearchParams();
  for (const [name, value] of params) {
    const cleanName = scrub(name);
    const cleanValue = sensitive.test(name) ? REDACTED : scrub(value);
    changed ||= cleanName !== name || cleanValue !== value;
    sanitized.append(cleanName, cleanValue);
  }
  return changed ? sanitized.toString() : undefined;
}

export function redactBody(
  text: string | undefined,
  state: TrafficBodyState | undefined,
  headers: TrafficHeaders,
  scrub: (text: string) => string,
): TrafficBody {
  let value = text ?? "";
  let outcome: TrafficBodyState =
    state ?? (text === undefined ? "omitted" : "complete");
  const contentType =
    headers.find((h) => h.name.toLowerCase() === "content-type")?.value ?? "";
  const clean = (item: unknown, depth = 0): unknown => {
    if (depth > 32) throw new Error("JSON nesting exceeds capture limit");
    if (Array.isArray(item)) return item.map((v) => clean(v, depth + 1));
    if (item && typeof item === "object")
      return Object.fromEntries(
        Object.entries(item).map(([key, v]) => [
          key,
          sensitive.test(key) ? REDACTED : clean(v, depth + 1),
        ]),
      );
    return typeof item === "string" ? scrub(item) : item;
  };
  if (text !== undefined && /json/i.test(contentType)) {
    try {
      const original = JSON.parse(value);
      const sanitized = clean(original);
      if (JSON.stringify(original) !== JSON.stringify(sanitized)) {
        value = JSON.stringify(sanitized);
        outcome = "redacted";
      }
    } catch {
      value = "";
      outcome = "omitted";
    }
  } else if (/application\/x-www-form-urlencoded/i.test(contentType)) {
    const form = redactParameters(new URLSearchParams(value), scrub);
    if (form !== undefined) {
      value = form;
      outcome = "redacted";
    }
  } else if (/multipart|octet-stream/i.test(contentType)) {
    value = "";
    outcome = "omitted";
  }
  const sanitized = scrub(value);
  if (sanitized !== value) outcome = "redacted";
  value = sanitized;
  if (Buffer.byteLength(value) > TRAFFIC_LIMITS.bodyBytes) {
    value = utf8Prefix(value, TRAFFIC_LIMITS.bodyBytes);
    if (outcome !== "redacted") outcome = "truncated";
  }
  return {
    text: value,
    state: outcome,
    bytes: Buffer.byteLength(value),
    sha256: digest(value),
  };
}
