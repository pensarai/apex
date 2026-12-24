// Importing through the api barrel would cycle. Use the leaf constants
// module directly.
import { getPensarApiUrl } from "../api/constants";
import { config } from "../config";
import type { ValidToken } from "./types";

/**
 * Decode a JWT payload without verifying the signature.
 * Used client-side to check token expiry before making API calls.
 */
function decodeJwtPayload(token: string): Record<string, unknown> | null {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return null;
    const payload = Buffer.from(parts[1], "base64url").toString("utf-8");
    return JSON.parse(payload);
  } catch {
    return null;
  }
}

/**
 * Check if a JWT access token is expired or about to expire.
 * Returns true if the token should be refreshed (expires within bufferSeconds).
 */
export function isTokenExpired(
  token: string,
  bufferSeconds: number = 60,
): boolean {
  const payload = decodeJwtPayload(token);
  if (!payload || typeof payload.exp !== "number") return true;

  // Cap the refresh buffer at 20% of the token's lifetime when `iat` is set.
  // WorkOS AuthKit access tokens default to a 300s TTL, so an uncapped 5m
  // buffer would treat every freshly issued token as expiring immediately.
  const effectiveBuffer =
    typeof payload.iat === "number" && payload.exp > payload.iat
      ? Math.min(bufferSeconds, Math.floor((payload.exp - payload.iat) / 5))
      : bufferSeconds;

  const nowSeconds = Math.floor(Date.now() / 1000);
  return payload.exp - nowSeconds < effectiveBuffer;
}

// Refresh ahead of expiry so a long command does not start with a token about to lapse.
const REFRESH_WINDOW_SECONDS = 5 * 60;
const REQUEST_TIMEOUT_MS = 10_000;
// Bounded below the 60s refresh-lock waiter timeout so a hung socket cannot
// starve other refreshing processes indefinitely; config writes use a separate
// lock and never wait on this request.
const REFRESH_EXCHANGE_TIMEOUT_MS = 45_000;

/**
 * Fetch the WorkOS client ID from the CLI config endpoint.
 * Caches the result for the lifetime of the process.
 */
let cachedClientId: string | null = null;

async function fetchWorkOSClientId(): Promise<string | null> {
  if (cachedClientId) return cachedClientId;

  try {
    const apiUrl = getPensarApiUrl();
    const response = await fetch(`${apiUrl}/api/cli/config`, {
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });

    if (!response.ok) return null;

    const data = (await response.json()) as { workosClientId: string };
    cachedClientId = data.workosClientId;
    return cachedClientId;
  } catch {
    return null;
  }
}

async function refreshErrorCode(response: Response): Promise<string> {
  const body = (await response.json().catch(() => null)) as {
    error?: unknown;
  } | null;
  return typeof body?.error === "string"
    ? body.error
    : `${response.status} ${response.statusText}`;
}

function tokenSubject(token: string | null | undefined): string | null {
  if (!token) return null;
  const payload = decodeJwtPayload(token);
  return typeof payload?.sub === "string" ? payload.sub : null;
}

function sameLoginIdentity(
  expected: { accessToken?: string | null; workspaceId?: string | null },
  stored: { accessToken?: string | null; workspaceId?: string | null },
): boolean {
  if (!stored.accessToken) return false;
  if (
    expected.workspaceId !== undefined &&
    (stored.workspaceId ?? null) !== (expected.workspaceId ?? null)
  ) {
    return false;
  }
  const expectedSub = tokenSubject(expected.accessToken);
  const storedSub = tokenSubject(stored.accessToken);
  if (expectedSub && storedSub && expectedSub !== storedSub) {
    return false;
  }
  return true;
}

/**
 * Refresh a WorkOS access token using the refresh token.
 * Updates the stored config with new tokens on success.
 *
 * @returns The new access token, or null if refresh fails
 */
async function refreshAccessToken(
  clientId: string,
  refreshToken: string,
  expected?: { accessToken?: string | null; workspaceId?: string | null },
): Promise<string | null> {
  try {
    const response = await fetch(
      "https://api.workos.com/user_management/authenticate",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client_id: clientId,
          grant_type: "refresh_token",
          refresh_token: refreshToken,
        }),
        signal: AbortSignal.timeout(REFRESH_EXCHANGE_TIMEOUT_MS),
      },
    );

    if (!response.ok) {
      const code = await refreshErrorCode(response);
      if (response.status === 400 && code === "invalid_grant") {
        // Recover if an older unlocked CLI process rotated the token for the
        // same login identity/workspace.
        const latest = await config.readStoredTokens();
        if (
          latest.refreshToken !== refreshToken &&
          latest.accessToken &&
          !isTokenExpired(latest.accessToken) &&
          (!expected || sameLoginIdentity(expected, latest))
        ) {
          return latest.accessToken;
        }
      }
      console.error(
        `[pensar] Could not refresh your Pensar Console session (${code}). Run \`pensar login\` to sign in again.`,
      );
      return null;
    }

    const data = (await response.json()) as {
      access_token: string;
      refresh_token: string;
    };

    const committed = await config.commitRefreshedTokens(refreshToken, {
      accessToken: data.access_token,
      refreshToken: data.refresh_token,
    });
    if (committed.saved) {
      return data.access_token;
    }
    if (
      committed.accessToken &&
      !isTokenExpired(committed.accessToken) &&
      (!expected || sameLoginIdentity(expected, committed))
    ) {
      return committed.accessToken;
    }
    return null;
  } catch (err) {
    console.error("[pensar] Token refresh error:", err);
    return null;
  }
}

let inFlightRefresh: {
  promise: Promise<string | null>;
  forceIfMatches?: string;
} | null = null;

/**
 * WorkOS refresh tokens are single-use, so every pensar process refreshes under
 * a dedicated refresh lock and first re-reads the store: another process may
 * already have rotated the token, and spending the old one again would fail.
 * General config writes use a separate lock so logout and settings saves never
 * wait on a slow WorkOS response.
 */
function refreshStoredToken(options?: {
  forceIfMatches?: string;
  expectedAccessToken?: string | null;
  workspaceId?: string | null;
}): Promise<string | null> {
  if (!inFlightRefresh) {
    const expected =
      options?.expectedAccessToken !== undefined ||
      options?.workspaceId !== undefined
        ? {
            accessToken: options?.expectedAccessToken,
            workspaceId: options?.workspaceId,
          }
        : undefined;
    const promise = config
      .withAuthRefreshLock(async () => {
        const stored = await config.readStoredTokens();
        if (expected && !sameLoginIdentity(expected, stored)) {
          return null;
        }
        if (options?.forceIfMatches) {
          if (
            stored.accessToken &&
            stored.accessToken !== options.forceIfMatches &&
            !isTokenExpired(stored.accessToken)
          ) {
            return stored.accessToken;
          }
        } else if (
          stored.accessToken &&
          !isTokenExpired(stored.accessToken, REFRESH_WINDOW_SECONDS)
        ) {
          return stored.accessToken;
        }
        if (!stored.refreshToken) return null;
        const clientId = await fetchWorkOSClientId();
        if (!clientId) return null;
        return refreshAccessToken(clientId, stored.refreshToken, expected);
      })
      .catch((err) => {
        console.error("[pensar] Token refresh error:", err);
        return null;
      })
      .finally(() => {
        inFlightRefresh = null;
      });
    inFlightRefresh = { promise, forceIfMatches: options?.forceIfMatches };
  }
  return inFlightRefresh.promise;
}

/**
 * Force-refresh a WorkOS session after a server rejects `rejectedToken` with 401.
 * Serialized through the same cross-process refresh lock; if another caller or
 * process already rotated past `rejectedToken` for the same login/workspace,
 * returns the stored token without hitting WorkOS again.
 */
export async function refreshTokenAfterUnauthorized(
  rejectedToken: string,
  options?: { workspaceId?: string | null },
): Promise<ValidToken | null> {
  if (inFlightRefresh) {
    const { promise, forceIfMatches } = inFlightRefresh;
    const pending = await promise;
    if (pending && pending !== rejectedToken) {
      const stored = await config.readStoredTokens();
      if (
        sameLoginIdentity(
          { accessToken: rejectedToken, workspaceId: options?.workspaceId },
          { accessToken: pending, workspaceId: stored.workspaceId },
        )
      ) {
        return { token: pending, type: "workos" };
      }
      return null;
    }
    if (forceIfMatches === rejectedToken) {
      return null;
    }
  }

  const newToken = await refreshStoredToken({
    forceIfMatches: rejectedToken,
    expectedAccessToken: rejectedToken,
    workspaceId: options?.workspaceId,
  });
  return newToken ? { token: newToken, type: "workos" } : null;
}

/**
 * Ensure a valid access token is available.
 * If the current token is expired, attempts to refresh it.
 *
 * @returns A valid access token, or null if no valid token is available
 */
export async function ensureValidToken(cfg: {
  accessToken?: string | null;
  refreshToken?: string | null;
  pensarAPIKey?: string | null;
  workspaceId?: string | null;
}): Promise<ValidToken | null> {
  if (cfg.accessToken) {
    if (!isTokenExpired(cfg.accessToken, REFRESH_WINDOW_SECONDS)) {
      return { token: cfg.accessToken, type: "workos" };
    }

    if (cfg.refreshToken) {
      const newToken = await refreshStoredToken({
        expectedAccessToken: cfg.accessToken,
        workspaceId: cfg.workspaceId,
      });
      if (newToken) {
        return { token: newToken, type: "workos" };
      }
    }

    if (!isTokenExpired(cfg.accessToken)) {
      const current = await config.readStoredTokens();
      if (
        current.accessToken === cfg.accessToken &&
        sameLoginIdentity(
          { accessToken: cfg.accessToken, workspaceId: cfg.workspaceId },
          current,
        )
      ) {
        return { token: cfg.accessToken, type: "workos" };
      }
    }
  }

  if (cfg.pensarAPIKey) {
    return { token: cfg.pensarAPIKey, type: "legacy" };
  }

  return null;
}
