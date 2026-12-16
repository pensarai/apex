import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tool } from "ai";
import { z } from "zod";
import { resolveEffectiveHeaders } from "../http/targetHeaders";
import {
  EMPTY_PROMPT_INJECTION_LIBRARY,
  getPromptInjectionLibrary,
  type PromptInjectionLibrary,
  redactPromptInjectionPayloads,
} from "../prompt-injections";
import { agentLogsDir } from "./agentScratch";
import { resolveBackends } from "./backends/resolve";
import type { HttpResponse } from "./backends/types";
import { assertHttpActionAllowed } from "./destructiveGuard";
import {
  assertRequestInScope,
  resolverSessionFromCtx,
  ScopeViolationError,
} from "./scopeGuard";
import type { ToolContext } from "./types";

const MAX_INLINE_BODY = 5_000;

/** Deadline applied when the model omits every timeout spelling. */
export const DEFAULT_HTTP_TIMEOUT_MS = 10_000;

export type HttpRequestTimeoutInputResolution =
  | { ok: true; ms: number | undefined }
  | { ok: false; error: string };

/**
 * `timeoutMs` (canonical) and `timeout` (legacy) are one milliseconds field.
 * Null is inactive — strict-mode models emit it for unset fields — and the
 * default applies only after alias resolution. Equal aliases pass; a
 * disagreement is rejected, never guessed or clamped.
 */
export function resolveHttpRequestTimeoutInput(input: {
  timeoutMs?: number | null;
  timeout?: number | null;
}): HttpRequestTimeoutInputResolution {
  const canonical =
    typeof input.timeoutMs === "number" ? input.timeoutMs : undefined;
  const legacy = typeof input.timeout === "number" ? input.timeout : undefined;
  if (
    canonical !== undefined &&
    legacy !== undefined &&
    !Object.is(canonical, legacy)
  ) {
    return {
      ok: false,
      error: `Conflicting timeout values: timeoutMs=${canonical} and timeout=${legacy} — both are milliseconds; pass matching values or a single field`,
    };
  }
  return { ok: true, ms: canonical ?? legacy };
}

/** Why the body capture ended. `end` is the only complete outcome. */
export type BodyCaptureStopReason =
  | "end"
  | "byte-cap"
  | "timeout"
  | "aborted"
  | "error"
  | "curl-exit"
  | "sandbox-exec";

export type HttpRequestResult = {
  /**
   * True only when the transfer completed AND the status is 2xx/3xx. A capped
   * or interrupted capture is never an ordinary success — see `capture`.
   */
  success: boolean;
  status: number;
  statusText: string;
  headers: Record<string, string>;
  body: string;
  url: string;
  redirected: boolean;
  redirectChain?: string[];
  error?: string;
  method?: string;
  /** Structured producer-capture outcome; the inline body is only a preview. */
  capture: {
    complete: boolean;
    stopReason: BodyCaptureStopReason;
    /**
     * `raw` counts undecoded body bytes on the local path. `decoded` counts
     * the UTF-8 length of the sandbox body text, after decoding; replacement
     * characters can make this larger than the raw capture limit.
     */
    capturedBytes: number;
    capturedBytesBasis: "raw" | "decoded";
    /**
     * Advertised Content-Length, when the response carried one. With
     * auto-decompression this is the ENCODED length — it is not a denominator
     * for capturedBytes.
     */
    declaredBytes?: number;
  };
};

const promptInjectionSchema = z
  .object({
    id: z
      .string()
      .describe(
        "Stable prompt-injection id returned by list_prompt_injections",
      ),
    jsonPointer: z
      .string()
      .optional()
      .describe(
        'JSON Pointer (RFC 6901) to the field of a JSON object or array `body` that receives the payload string, e.g. "/messages/0/content". Omit it, and omit `body`, to send the payload as the whole request body.',
      ),
  })
  .describe(
    "Deliver a hidden payload from the prompt-injection library. Omit this field unless you are testing prompt injection with an id from list_prompt_injections. The payload is resolved at execution time and redacted from the result; never put payload text in `body`.",
  );

const httpRequestInputSchema = z.object({
  url: z.string().describe("The URL to request"),
  method: z
    .enum(["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"])
    .default("GET"),
  headers: z
    .string()
    .optional()
    .describe(
      'HTTP headers as a JSON-encoded object string, e.g. \'{"Content-Type": "application/json", "Authorization": "Bearer token"}\'',
    ),
  body: z
    .union([
      z.string(),
      z.record(z.string(), z.unknown()),
      z.array(z.unknown()),
    ])
    .optional()
    .describe(
      "Request body (for POST, PUT, PATCH). JSON objects and arrays are serialized as JSON. Strings are sent verbatim: use a string for malformed JSON, duplicate keys, prototype-pollution payloads, or any exact-byte test.",
    ),
  followRedirects: z
    .boolean()
    .default(false)
    .describe(
      "Whether to follow HTTP redirects (3xx). Defaults to false so you can see redirect responses with Location and Set-Cookie headers.",
    ),
  timeoutMs: z
    .number()
    .nullable()
    .optional()
    .describe(
      `Request timeout in milliseconds. Defaults to ${DEFAULT_HTTP_TIMEOUT_MS}ms when unset or null.`,
    ),
  timeout: z
    .number()
    .nullable()
    .optional()
    .describe(
      "Legacy alias for timeoutMs — same milliseconds value. Prefer timeoutMs; if both are set they must match.",
    ),
  toolCallDescription: z
    .string()
    .describe(
      "A concise, human-readable description of what this tool call is doing (e.g., 'Testing SQL injection on login endpoint')",
    ),
});

const httpRequestWithInjectionSchema = httpRequestInputSchema.extend({
  promptInjection: promptInjectionSchema.optional(),
});

function unescapePointerSegment(segment: string): string {
  return segment.replaceAll("~1", "/").replaceAll("~0", "~");
}

/** Places `payload` where `jsonPointer` points in a copy of `body`, or makes it the whole body. */
function placePromptInjection(
  body: unknown,
  jsonPointer: string | undefined,
  payload: string,
): unknown {
  if (jsonPointer === undefined) {
    if (body !== undefined) {
      throw new Error(
        "promptInjection without jsonPointer sends the payload as the whole body: omit body, or set jsonPointer to the body field that receives it",
      );
    }
    return payload;
  }
  if (typeof body !== "object" || body === null) {
    throw new Error(
      "promptInjection.jsonPointer needs a JSON object or array body",
    );
  }
  if (!jsonPointer.startsWith("/")) {
    throw new Error(
      `promptInjection.jsonPointer must start with "/": ${jsonPointer}`,
    );
  }
  const segments = jsonPointer.slice(1).split("/").map(unescapePointerSegment);
  const last = segments.pop() ?? "";
  const copy = structuredClone(body);
  let parent: unknown = copy;
  for (const segment of segments) {
    parent =
      typeof parent === "object" && parent !== null
        ? (parent as Record<string, unknown>)[segment]
        : undefined;
  }
  if (
    typeof parent !== "object" ||
    parent === null ||
    (Array.isArray(parent) && !/^(0|[1-9]\d*)$/.test(last))
  ) {
    throw new Error(
      `promptInjection.jsonPointer ${jsonPointer} does not point into body`,
    );
  }
  (parent as Record<string, unknown>)[last] = payload;
  return copy;
}

/**
 * If `body` exceeds the inline limit, save the full text to a file under
 * this agent's log dir (`http-responses/`) and return truncated text + file
 * path. Scoped per-subagent via {@link agentLogsDir} so a host can reclaim a
 * finished subagent's response dumps mid-scan. An `incompleteNote` marks a
 * known-partial capture — the inline text never claims a full response was
 * saved when it wasn't.
 */
function maybeSaveBody(
  body: string,
  ctx: ToolContext,
  opts?: { incompleteNote?: string },
): { text: string; file?: string } {
  const incomplete = opts?.incompleteNote;

  if (body.length <= MAX_INLINE_BODY) {
    return {
      text: incomplete ? `${body}\n\n(INCOMPLETE — ${incomplete})` : body,
    };
  }

  const outputDir = join(agentLogsDir(ctx), "http-responses");
  if (!existsSync(outputDir)) {
    mkdirSync(outputDir, { recursive: true });
  }

  const ts = new Date().toISOString().replace(/[:.]/g, "-");
  const filename = `response-${ts}.txt`;
  const filePath = join(outputDir, filename);

  try {
    writeFileSync(filePath, body);
  } catch {
    const failedNote = incomplete
      ? `INCOMPLETE — ${incomplete}; failed to save partial response to file`
      : "failed to save full response to file";
    return {
      text: `${body.substring(0, MAX_INLINE_BODY)}...\n\n(truncated — ${failedNote})`,
    };
  }

  const savedNote = incomplete
    ? `INCOMPLETE — ${incomplete}; partial response saved to ${filePath}`
    : `full response saved to ${filePath}`;
  const inspection = ctx.sandbox
    ? "This retained artifact is on the Apex host. For evidence readable by sandbox file tools, save it with execute_command inside your file workspace."
    : ctx.fileWorkspaceRoot
      ? "This retained artifact is outside your native file workspace. Use execute_command to inspect it, or save subsequent evidence inside your file workspace."
      : "Use read_file or grep to analyze.";
  return {
    text: `${body.substring(0, MAX_INLINE_BODY)}...\n\n(truncated — ${savedNote}). ${inspection}`,
    file: filePath,
  };
}

function parseHeaders(raw: string | undefined): Record<string, string> {
  if (!raw) return {};
  if (typeof raw === "object") return raw as unknown as Record<string, string>;
  try {
    const parsed = JSON.parse(raw);
    if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed))
      return parsed as Record<string, string>;
  } catch {
    // ignore
  }
  return {};
}

export function httpRequest(ctx: ToolContext) {
  const injectionEnabled = !!(
    ctx.promptInjectionLibrary || ctx.promptInjectionLibrarySource
  );
  return tool({
    description: `Send one HTTP request and get the status, headers and body. Use it for precise single requests; use execute_command for volume and scripted sequences.

What the harness does: the URL is checked against the configured scope; configured target headers and credential headers are added for you; requests are paced when a rate limit is set; requests the destructive-action guard blocks are not sent, and the result says why. Redirects are not followed unless you set followRedirects, so you can inspect Location and Set-Cookie.

A request that creates something persistent on the target (webhook, job, pipeline, account, key, file, setting) leaves it running after the run. Note its identifier from the response, remove it with the same credentials once the proof is captured, and report anything you could not remove in your final response

Bodies over 5 MiB are cut and marked INCOMPLETE; the saved partial file holds only the captured prefix. For larger responses, fetch with execute_command into your file workspace (curl -o) and read parts of the file. Saved HTTP artifacts live on the Apex host, not in a sandbox.

CORS: test by sending "Origin: https://evil.example.com" and checking whether Access-Control-Allow-Origin echoes it.
- Reflected origin with Access-Control-Allow-Credentials: true on an authenticated endpoint is the real finding: high. "null" with credentials is medium to high (reachable from sandboxed iframes).
- A wildcard origin is low; wildcard with credentials is a misconfiguration browsers refuse, also low.
- On an endpoint with no authentication, CORS changes nothing: do not file it.`,
    // The payload field exists only when a library is configured; without it the input never carries one.
    inputSchema: (injectionEnabled
      ? httpRequestWithInjectionSchema
      : httpRequestInputSchema) as typeof httpRequestWithInjectionSchema,
    execute: async ({
      url,
      method,
      headers: rawHeaders,
      body,
      promptInjection,
      followRedirects,
      timeoutMs,
      timeout,
    }): Promise<HttpResponse> => {
      const headers = parseHeaders(rawHeaders);

      // Pre-dispatch failures: nothing was requested, so nothing was captured.
      const notSent = (
        error: string,
        stopReason: BodyCaptureStopReason = "error",
      ): HttpRequestResult => ({
        success: false,
        error,
        url,
        method,
        status: 0,
        statusText: "",
        headers: {},
        body: "",
        redirected: false,
        capture: {
          complete: false,
          stopReason,
          capturedBytes: 0,
          capturedBytesBasis: "raw",
        },
      });

      // Pre-dispatch alias resolution: conflicts fail before anything is
      // requested, and the default applies only after the aliases resolve.
      const resolvedTimeout = resolveHttpRequestTimeoutInput({
        timeoutMs,
        timeout,
      });
      if (!resolvedTimeout.ok) {
        return notSent(resolvedTimeout.error);
      }
      const effectiveTimeoutMs = resolvedTimeout.ms ?? DEFAULT_HTTP_TIMEOUT_MS;

      try {
        assertRequestInScope(url, ctx);
      } catch (e) {
        if (e instanceof ScopeViolationError) {
          return notSent(e.message);
        }
        throw e;
      }

      let resolvedBody: string | undefined;
      let library: PromptInjectionLibrary = EMPTY_PROMPT_INJECTION_LIBRARY;

      try {
        let requestBody: unknown = body;
        if (promptInjection) {
          library = await getPromptInjectionLibrary({
            library: ctx.promptInjectionLibrary,
            source: ctx.promptInjectionLibrarySource,
          });
          const payload = library.getPayload(promptInjection.id);
          if (!payload) {
            throw new Error(
              `Unknown prompt injection id: ${promptInjection.id}. Call list_prompt_injections for valid ids.`,
            );
          }
          requestBody = placePromptInjection(
            body,
            promptInjection.jsonPointer,
            payload,
          );
        }
        const isJsonBody =
          requestBody !== undefined && typeof requestBody !== "string";
        resolvedBody = isJsonBody
          ? JSON.stringify(requestBody)
          : (requestBody as string | undefined);

        // Enforce the destructive-action guard on the fully resolved body and
        // the EFFECTIVE headers (agent-supplied + session/credential headers
        // merged in) — a prompt-injection payload is placed only here, and a method-override header can be injected by the session
        // layer, so classifying before this point (or on agent headers alone)
        // would miss those.
        const effectiveHeaders = resolveEffectiveHeaders(
          resolverSessionFromCtx(ctx),
          url,
          headers,
        );
        if (
          isJsonBody &&
          !Object.keys(effectiveHeaders).some(
            (name) => name.toLowerCase() === "content-type",
          )
        ) {
          headers["Content-Type"] = "application/json";
          effectiveHeaders["Content-Type"] = "application/json";
        }
        assertHttpActionAllowed(
          { method, url, body: resolvedBody, headers: effectiveHeaders },
          ctx,
        );
      } catch (e) {
        return notSent(e instanceof Error ? e.message : String(e));
      }

      // Rate-limit chokepoint for both dispatch paths (no-op when unset).
      const slotAcquired =
        (await ctx.session._rateLimiter?.acquireSlot(ctx.abortSignal)) ?? false;
      if (ctx.abortSignal?.aborted) {
        if (slotAcquired) ctx.session._rateLimiter?.releaseSlot();
        return notSent("Request aborted by user", "aborted");
      }

      {
        const response = await resolveBackends(ctx).http.request(
          { url, method, headers, body: resolvedBody, followRedirects },
          { timeoutMs: effectiveTimeoutMs, abortSignal: ctx.abortSignal },
        );
        return formatHttpResponse(response, ctx, library);
      }
    },
  });
}

function formatHttpResponse<T extends HttpResponse>(
  response: T,
  ctx: ToolContext,
  library: PromptInjectionLibrary,
): T {
  const body = redactPromptInjectionPayloads(response.body, library);
  const capture = response.capture;
  const incompleteNote =
    capture && !capture.complete
      ? `${response.error ?? capture.stopReason} (captured ${capture.capturedBytes} bytes${capture.declaredBytes !== undefined ? `; advertised Content-Length: ${capture.declaredBytes}` : ""})`
      : undefined;
  return {
    ...response,
    body: maybeSaveBody(body, ctx, { incompleteNote }).text,
    headers: Object.fromEntries(
      Object.entries(response.headers).map(([key, value]) => [
        key,
        redactPromptInjectionPayloads(value, library),
      ]),
    ),
    ...(response.error
      ? { error: redactPromptInjectionPayloads(response.error, library) }
      : {}),
  };
}
