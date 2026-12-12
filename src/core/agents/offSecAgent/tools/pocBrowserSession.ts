import { resolveBackends } from "../../../tools/backends/resolve";
import { assertUrlInScope } from "./scopeGuard";
import type { ToolContext } from "./types";

/** Environment variable a PoC reads the live browser session's Cookie header from. */
export const BROWSER_COOKIE_ENV = "BROWSER_COOKIE";

export type PocBrowserSession =
  | { ok: true; env: Record<string, string>; secrets: string[] }
  | { ok: false; message: string };

function inScopeUrl(raw: string, ctx: ToolContext): string | undefined {
  const candidate = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
  try {
    const url = new URL(candidate).href;
    assertUrlInScope(url, ctx);
    return url;
  } catch {
    return undefined;
  }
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
  const cookies = result.cookies ?? [];
  if (cookies.length === 0) {
    return {
      ok: false,
      message: `useBrowserSession found no browser cookies for ${urls.join(", ")}. Sign in with the browser tools first, or set useBrowserSession to false if the session lives in a header or localStorage.`,
    };
  }
  const header = cookies.map((c) => `${c.name}=${c.value}`).join("; ");
  if (/[\r\n\0]/.test(header)) {
    return {
      ok: false,
      message:
        "useBrowserSession: a browser cookie contains a line break or NUL byte.",
    };
  }
  return {
    ok: true,
    env: { [BROWSER_COOKIE_ENV]: header },
    secrets: [header, ...cookies.map((c) => c.value)],
  };
}
