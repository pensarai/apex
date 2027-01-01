import { describe, expect, it, vi } from "vitest";
import type { SessionInfo } from "../session";
import {
  BROWSER_COOKIE_ENV,
  readPocBrowserSession,
  readPocBrowserSessionForOrigin,
} from "./pocBrowserSession";
import type { ToolContext } from "./types";

function makeSession(
  targets: string[] = ["https://app.example.com"],
  allowedHosts?: string[],
): SessionInfo {
  return {
    id: "ses_test",
    name: "test",
    rootPath: "/tmp/ses_test",
    pocsPath: "/tmp/ses_test/pocs",
    findingsPath: "/tmp/ses_test/findings",
    scratchpadPath: "/tmp/ses_test/scratchpad",
    logsPath: "/tmp/ses_test/logs",
    targets,
    config: allowedHosts
      ? { scopeConstraints: { strictScope: true, allowedHosts } }
      : {},
  } as unknown as SessionInfo;
}

describe("pocBrowserSession", () => {
  it("readPocBrowserSession returns cookieOrigin for the single host read", async () => {
    const getCookies = vi.fn(async () => ({
      success: true,
      cookies: [
        { name: "sid", value: "tok-1" },
        { name: "csrf", value: "tok-2" },
      ],
    }));
    const ctx = {
      session: makeSession(["https://app.example.com"]),
      target: "https://app.example.com",
      backends: { browser: { getCookies } },
    } as unknown as ToolContext;

    const result = await readPocBrowserSession(
      ctx,
      "https://app.example.com/api/me?token=1#frag",
    );
    expect(result).toEqual({
      ok: true,
      cookieOrigin: "https://app.example.com/api/me",
      env: { [BROWSER_COOKIE_ENV]: "sid=tok-1; csrf=tok-2" },
      secrets: ["sid=tok-1; csrf=tok-2", "tok-1", "tok-2"],
    });
  });

  it("readPocBrowserSessionForOrigin preserves validated path while stripping userinfo, query, and fragment", async () => {
    const readCookies = vi.fn(async ({ urls }: { urls: string[] }) => ({
      success: true,
      cookies: urls.some((u) => new URL(u).pathname === "/account")
        ? [
            {
              name: "session",
              value: "path-secret-val",
              domain: "app.example.com",
              path: "/account",
              httpOnly: true,
              secure: true,
            },
          ]
        : [],
    }));
    const result = await readPocBrowserSessionForOrigin(
      "https://user:pass@app.example.com/account?x=1#frag",
      {
        session: makeSession(["https://app.example.com"], ["app.example.com"]),
        target: "https://app.example.com",
      },
      readCookies,
    );
    expect(readCookies).toHaveBeenCalledWith({
      urls: ["https://app.example.com/account"],
    });
    expect(result).toEqual({
      ok: true,
      cookieOrigin: "https://app.example.com/account",
      env: { [BROWSER_COOKIE_ENV]: "session=path-secret-val" },
      secrets: ["session=path-secret-val", "path-secret-val"],
    });
  });

  it("readPocBrowserSessionForOrigin continues to support origin-only inputs", async () => {
    const readCookies = vi.fn(async () => ({
      success: true,
      cookies: [
        {
          name: "session",
          value: "root-secret-val",
          domain: "app.example.com",
          path: "/",
          httpOnly: true,
          secure: true,
        },
      ],
    }));
    const result = await readPocBrowserSessionForOrigin(
      "https://app.example.com",
      {
        session: makeSession(["https://app.example.com"], ["app.example.com"]),
        target: "https://app.example.com",
      },
      readCookies,
    );
    expect(readCookies).toHaveBeenCalledWith({
      urls: ["https://app.example.com/"],
    });
    expect(result).toEqual({
      ok: true,
      cookieOrigin: "https://app.example.com",
      env: { [BROWSER_COOKIE_ENV]: "session=root-secret-val" },
      secrets: ["session=root-secret-val", "root-secret-val"],
    });
  });

  it("readPocBrowserSessionForOrigin rejects out-of-scope origins without reading cookies", async () => {
    const readCookies = vi.fn();
    const result = await readPocBrowserSessionForOrigin(
      "https://evil.example.net",
      {
        session: makeSession(["https://app.example.com"], ["app.example.com"]),
        target: "https://app.example.com",
      },
      readCookies,
    );
    expect(readCookies).not.toHaveBeenCalled();
    expect(result).toMatchObject({ ok: false, reason: "out-of-scope" });
  });

  it("readPocBrowserSessionForOrigin returns reason empty when no cookies exist", async () => {
    const readCookies = vi.fn(async () => ({ success: true, cookies: [] }));
    const result = await readPocBrowserSessionForOrigin(
      "https://app.example.com",
      {
        session: makeSession(["https://app.example.com"]),
        target: "https://app.example.com",
      },
      readCookies,
    );
    expect(result).toMatchObject({ ok: false, reason: "empty" });
  });

  it("readPocBrowserSessionForOrigin rejects non-http(s) schemes", async () => {
    const readCookies = vi.fn();
    const result = await readPocBrowserSessionForOrigin(
      "file:///etc/passwd",
      {
        session: makeSession(["https://app.example.com"]),
        target: "https://app.example.com",
      },
      readCookies,
    );
    expect(readCookies).not.toHaveBeenCalled();
    expect(result).toMatchObject({ ok: false, reason: "invalid" });
  });
});
