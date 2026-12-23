/**
 * Shared HTTP client helpers for the Pensar Console REST API.
 *
 * Auth is handled via Bearer token (WorkOS JWT) or API key, with an
 * X-Workspace-Id header for JWT auth.
 */

import type { ValidToken } from "../auth";
import { ensureValidToken, refreshTokenAfterUnauthorized } from "../auth";
import { config } from "../config";
import { clientIdentityHeaders } from "./clientIdentity";
import { getPensarApiUrl } from "./constants";

function buildAuthHeaders(
  token: string,
  workspaceId?: string | null,
): Record<string, string> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Authorization: `Bearer ${token}`,
    ...clientIdentityHeaders(),
  };

  if (workspaceId) {
    headers["X-Workspace-Id"] = workspaceId;
  }

  return headers;
}

async function resolveAuth(): Promise<{
  token: ValidToken;
  workspaceId?: string | null;
}> {
  const cfg = await config.get();

  const validToken = await ensureValidToken({
    accessToken: cfg.accessToken,
    refreshToken: cfg.refreshToken,
    pensarAPIKey: cfg.pensarAPIKey,
    workspaceId: cfg.workspaceId,
  });

  if (!validToken) {
    throw new Error(
      "Not authenticated. Run `/login` in Apex or `pensar login` to reconnect to Pensar Console.",
    );
  }

  return { token: validToken, workspaceId: cfg.workspaceId };
}

export async function apiRequest<T>(
  method: string,
  path: string,
  body?: unknown,
): Promise<T> {
  const baseUrl = getPensarApiUrl();
  const { token, workspaceId } = await resolveAuth();
  const url = `${baseUrl}${path}`;
  const serializedBody = body !== undefined ? JSON.stringify(body) : undefined;

  const send = (bearerToken: string) => {
    const init: RequestInit = {
      method,
      headers: buildAuthHeaders(bearerToken, workspaceId),
    };
    if (serializedBody !== undefined) {
      init.body = serializedBody;
    }
    return fetch(url, init);
  };

  let response = await send(token.token);

  if (response.status === 401 && token.type === "workos") {
    const refreshed = await refreshTokenAfterUnauthorized(token.token, {
      workspaceId,
    });
    if (refreshed) {
      await response.body?.cancel().catch(() => {});
      response = await send(refreshed.token);
    }
  }

  if (!response.ok) {
    const text = await response.text();
    let message: string;
    try {
      const err = JSON.parse(text) as { error?: string; detail?: string };
      message =
        err.error && err.detail && err.detail !== err.error
          ? `${err.error}: ${err.detail}`
          : (err.error ?? err.detail ?? text);
    } catch {
      message = text;
    }
    throw new Error(`API error (${response.status}): ${message}`);
  }

  // Some endpoints (e.g. 204-equivalent success responses) may return no body.
  const text = await response.text();
  if (!text) return undefined as T;
  return JSON.parse(text) as T;
}
