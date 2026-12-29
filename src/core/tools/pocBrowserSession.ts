import { resolveBackends } from "./backends/resolve";
import type { BrowserCookiesResult } from "./backends/types";
import { assertUrlInScope } from "./scopeGuard";
import type { ToolContext } from "./types";

/** Environment variable a PoC reads the live browser session's Cookie header from. */
export const BROWSER_COOKIE_ENV = "BROWSER_COOKIE";

export type PocBrowserSession =
  | {
      ok: true;
      env: Record<string, string>;
      secrets: string[];
      /** Origin (scheme + host) whose cookies were loaded for the PoC. */
      cookieOrigin: string;
    }
  | { ok: false; message: string };

export type PocBrowserOriginSession =
  | {
      ok: true;
      env: Record<string, string>;
      secrets: string[];
      cookieOrigin: string;
    }
  | {
      ok: false;
      reason: "out-of-scope" | "empty" | "invalid" | "error";
      message: string;
    };

function inScopeUrl(
  raw: string,
  ctx: Pick<ToolContext, "session" | "target">,
): string | undefined {
  const candidate = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
  try {
    const url = new URL(candidate).href;
    assertUrlInScope(url, ctx as ToolContext);
    return url;
  } catch {
    return undefined;
  }
}

function buildCookieSession(
  cookies: NonNullable<BrowserCookiesResult["cookies"]>,
  cookieOrigin: string,
): PocBrowserOriginSession {
  if (cookies.length === 0) {
    return {
      ok: false,
      reason: "empty",
      message: `useBrowserSession found no browser cookies for ${cookieOrigin}. Sign in with the browser tools first, or set useBrowserSession to false if the session lives in a header or localStorage.`,
    };
  }
  const header = cookies.map((c) => `${c.name}=${c.value}`).join("; ");
  if (/[\r\n\0]/.test(header)) {
    return {
      ok: false,
      reason: "invalid",
      message:
        "useBrowserSession: a browser cookie contains a line break or NUL byte.",
    };
  }
  return {
    ok: true,
    cookieOrigin,
    env: { [BROWSER_COOKIE_ENV]: header },
    secrets: [header, ...cookies.map((c) => c.value)],
  };
}

function normalizeCookieTarget(parsed: URL): string {
  return parsed.pathname && parsed.pathname !== "/"
    ? `${parsed.origin}${parsed.pathname}`
    : parsed.origin;
}

/**
 * Read browser cookies for a previously resolved PoC origin (and optional path) using a caller-supplied
 * reader (e.g. a non-journaled host read), re-checking that the target is in scope.
 */
export async function readPocBrowserSessionForOrigin(
  origin: string,
  ctx: Pick<ToolContext, "session" | "target">,
  readCookies: (input: { urls: string[] }) => Promise<BrowserCookiesResult>,
): Promise<PocBrowserOriginSession> {
  let parsed: URL;
  try {
    parsed = new URL(origin);
  } catch {
    return {
      ok: false,
      reason: "invalid",
      message: `Invalid PoC browser session origin: ${origin}`,
    };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return {
      ok: false,
      reason: "invalid",
      message: `Unsupported PoC browser session scheme: ${parsed.protocol}`,
    };
  }
  const normalizedOrigin = normalizeCookieTarget(parsed);
  const checked = inScopeUrl(normalizedOrigin, ctx);
  if (!checked) {
    return {
      ok: false,
      reason: "out-of-scope",
      message: `PoC browser session origin is out of scope: ${normalizedOrigin}`,
    };
  }
  const result = await readCookies({ urls: [checked] });
  if (!result.success) {
    return {
      ok: false,
      reason: "error",
      message: `useBrowserSession could not read the browser's cookies: ${result.error ?? "unknown error"}`,
    };
  }
  return buildCookieSession(result.cookies ?? [], normalizedOrigin);
}

/**
 * Read the browser's current cookies for the finding endpoint's host (the
 * target's when the endpoint is a path), so a PoC run in a fresh shell carries the session the browser
 * holds now. Read at PoC time: a cookie copied earlier may have rotated.
 */
export async function readPocBrowserSession(
  ctx: ToolContext,
  endpoint: string,
): Promise<PocBrowserSession> {
  const inScope = [
    ...new Set(
      [endpoint, ctx.target, ...ctx.session.targets]
        .filter((raw): raw is string => !!raw && !raw.startsWith("/"))
        .map((raw) => inScopeUrl(raw, ctx))
        .filter((url): url is string => url !== undefined),
    ),
  ];
  // One host's session only: another in-scope target's cookies must not ride
  // along to the host this finding is on.
  const host = inScope[0] && new URL(inScope[0]).host;
  const urls = inScope.filter((url) => new URL(url).host === host);
  if (urls.length === 0) {
    return {
      ok: false,
      message:
        "useBrowserSession needs an http(s) target or endpoint to read cookies for.",
    };
  }

  const result = await resolveBackends(ctx).browser.getCookies({ urls });
  if (!result.success) {
    return {
      ok: false,
      message: `useBrowserSession could not read the browser's cookies: ${result.error ?? "unknown error"}`,
    };
  }
  const cookieOrigin = normalizeCookieTarget(new URL(urls[0]));
  const built = buildCookieSession(result.cookies ?? [], cookieOrigin);
  if (!built.ok) {
    return {
      ok: false,
      message:
        built.reason === "empty"
          ? `useBrowserSession found no browser cookies for ${urls.join(", ")}. Sign in with the browser tools first, or set useBrowserSession to false if the session lives in a header or localStorage.`
          : built.message,
    };
  }
  return built;
}
