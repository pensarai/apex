import { createHash } from "node:crypto";
import type {
  TrafficBody,
  TrafficBodyState,
  TrafficHeaders,
  TrafficInput,
} from "./types";
import { TRAFFIC_LIMITS } from "./types";

const sensitive =
  /^(authorization|proxy-authorization|cookie|set-cookie|auth|x-auth|pwd|pass|key|code|otp|pin|jwt|sig|signature|assertion|.*(?:password|passwd|passphrase|secret|token|(?:api|private|access)[-_]?key|csrf|xsrf|session|credential|signature).*)$/i;
export const REDACTED = "[REDACTED]";

export function redactKnownSecrets(text: string, secrets: string[]): string {
  const variants = new Set<string>();
  for (const secret of secrets.filter(Boolean)) {
    const encoded = encodeURIComponent(secret);
    for (const value of [
      secret,
      encoded,
      encodeURIComponent(encoded),
      encoded.replaceAll("%20", "+"),
      JSON.stringify(secret).slice(1, -1),
      Buffer.from(secret).toString("base64"),
      Buffer.from(secret).toString("base64url"),
    ]) {
      variants.add(value);
      variants.add(
        value.replace(/%[0-9A-F]{2}/g, (encodedByte) =>
          encodedByte.toLowerCase(),
        ),
      );
    }
  }
  for (const value of [...variants].sort((a, b) => b.length - a.length))
    text = text.split(value).join(REDACTED);
  return text;
}

function headerSecrets(headers: TrafficHeaders): string[] {
  return headers.flatMap(({ name, value }) => {
    if (!sensitive.test(name)) return [];
    if (/^(set-cookie|cookie)$/i.test(name))
      return [
        value,
        ...(name.toLowerCase() === "set-cookie"
          ? [value.split(";")[0]!]
          : value.split(";")
        ).map((cookie) => cookie.slice(cookie.indexOf("=") + 1).trim()),
      ];
    const auth = /^(Basic|Bearer)\s+(.+)$/i.exec(value);
    if (!auth) return [value];
    const decoded =
      auth[1]!.toLowerCase() === "basic"
        ? Buffer.from(auth[2]!, "base64").toString("utf8")
        : "";
    return [value, auth[2]!, decoded, decoded.slice(decoded.indexOf(":") + 1)];
  });
}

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
    if (name !== header.name || scrub(name) !== name) {
      result.push({
        name: "x-apex-capture-omitted",
        value:
          name !== header.name ? "header name limit" : "header name redacted",
      });
      continue;
    }
    let value =
      sensitive.test(name) ||
      /^(link|refresh|www-authenticate|proxy-authenticate)$/i.test(name)
        ? REDACTED
        : scrub(header.value);
    if (/^(location|content-location|referer|referrer)$/i.test(name)) {
      try {
        const url = new URL(header.value, "https://redaction.invalid/");
        if (redactUrl(url.href, scrub) !== url.href) value = REDACTED;
      } catch {
        value = REDACTED;
      }
    }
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
  const secrets = [...params]
    .filter(([name]) => sensitive.test(name))
    .map(([, value]) => value);
  const scrubField = (text: string) => redactKnownSecrets(scrub(text), secrets);
  let changed = false;
  const sanitized = new URLSearchParams();
  for (const [name, value] of params) {
    const cleanName = scrubField(name);
    const cleanValue = sensitive.test(name) ? REDACTED : scrubField(value);
    changed ||= cleanName !== name || cleanValue !== value;
    sanitized.append(cleanName, cleanValue);
  }
  return changed ? sanitized.toString() : undefined;
}

function jsonSecrets(item: unknown, hidden = false, depth = 0): string[] {
  if (depth > 32) throw new Error("JSON nesting exceeds capture limit");
  if (Array.isArray(item))
    return item.flatMap((v) => jsonSecrets(v, hidden, depth + 1));
  if (item && typeof item === "object")
    return Object.entries(item).flatMap(([key, value]) =>
      jsonSecrets(value, hidden || sensitive.test(key), depth + 1),
    );
  return hidden && (typeof item === "string" || typeof item === "number")
    ? [String(item)]
    : [];
}

export function exchangeSecrets(input: TrafficInput): string[] {
  const secrets = headerSecrets([
    ...(input.requestHeaders ?? []),
    ...(input.responseHeaders ?? []),
  ]);
  for (const [name, value] of new URL(input.url).searchParams)
    if (sensitive.test(name)) secrets.push(value);
  for (const [body, headers] of [
    [input.requestBody, input.requestHeaders],
    [input.responseBody, input.responseHeaders],
  ] as const) {
    const mediaType = headers
      ?.find((h) => h.name.toLowerCase() === "content-type")
      ?.value.split(";")[0]
      ?.trim()
      .toLowerCase();
    try {
      if (body && /^application\/(?:[\w.+-]+\+)?json$/.test(mediaType ?? ""))
        secrets.push(...jsonSecrets(JSON.parse(body)));
      else if (mediaType === "application/x-www-form-urlencoded")
        for (const [name, value] of new URLSearchParams(body))
          if (sensitive.test(name)) secrets.push(value);
    } catch {
      // Unparseable bodies are omitted by redactBody.
    }
  }
  return secrets;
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
  const mediaType = contentType.split(";")[0]!.trim().toLowerCase();
  let secrets: string[] = [];
  const scrubField = (text: string) => redactKnownSecrets(scrub(text), secrets);
  const clean = (item: unknown, depth = 0): unknown => {
    if (depth > 32) throw new Error("JSON nesting exceeds capture limit");
    if (Array.isArray(item)) return item.map((v) => clean(v, depth + 1));
    if (item && typeof item === "object")
      return Object.fromEntries(
        Object.entries(item).map(([key, v]) => [
          scrubField(key),
          sensitive.test(key) ? REDACTED : clean(v, depth + 1),
        ]),
      );
    if (typeof item === "number" && secrets.includes(String(item)))
      return REDACTED;
    return typeof item === "string" ? scrubField(item) : item;
  };
  if (outcome !== "complete") {
    value = "";
    outcome = "omitted";
  } else if (
    value !== "" &&
    /^application\/(?:[\w.+-]+\+)?json$/.test(mediaType)
  ) {
    try {
      const original = JSON.parse(value);
      secrets = jsonSecrets(original);
      const sanitized = clean(original);
      if (JSON.stringify(original) !== JSON.stringify(sanitized)) {
        value = JSON.stringify(sanitized);
        outcome = "redacted";
      }
    } catch {
      value = "";
      outcome = "omitted";
    }
  } else if (mediaType === "application/x-www-form-urlencoded") {
    const form = redactParameters(new URLSearchParams(value), scrub);
    if (form !== undefined) {
      value = form;
      outcome = "redacted";
    }
  } else if (value !== "") {
    // Unknown body formats have no structural redaction boundary.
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
