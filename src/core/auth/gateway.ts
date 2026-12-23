// Importing through the api barrel would cycle. Use the leaf constants
// module directly.
import { getPensarGatewayUrl } from "../api/constants";
import { config } from "../config";
import { ensureValidToken, refreshTokenAfterUnauthorized } from "./token";

export interface GatewayValidateResult {
  workspace: { name: string };
  credits: { balance: number };
  signingKey?: string;
  gatewayUrl?: string;
}

export interface ValidateGatewayOptions {
  token?: string;
  workspaceId?: string | null;
  gatewayUrl?: string;
  persist?: boolean;
  timeoutMs?: number;
}

/**
 * Validate an auth session against the Pensar Gateway and return
 * workspace + credit information.
 *
 * Resolves the gateway URL from config (server-issued) with a fallback to the
 * default gateway URL, obtains a valid token, and includes the workspace header
 * for all token types.
 *
 * If the response includes updated gateway config (signingKey / gatewayUrl),
 * persists them automatically unless `options.persist` is false.
 *
 * @returns null when the user is not authenticated.
 * @throws  on network / HTTP errors.
 */
export async function validateGateway(
  options?: ValidateGatewayOptions,
): Promise<GatewayValidateResult | null> {
  let tokenResult: { token: string; type: "workos" | "legacy" } | null;
  let workspaceId: string | null | undefined;
  let gatewayUrl: string;

  if (options?.token) {
    tokenResult = { token: options.token, type: "legacy" };
    workspaceId = options.workspaceId;
    gatewayUrl = options.gatewayUrl || getPensarGatewayUrl();
  } else {
    const cfg = await config.get();
    tokenResult = await ensureValidToken({
      accessToken: cfg.accessToken,
      refreshToken: cfg.refreshToken,
      pensarAPIKey: cfg.pensarAPIKey,
      workspaceId: cfg.workspaceId,
    });
    workspaceId = cfg.workspaceId;
    gatewayUrl = options?.gatewayUrl || cfg.gatewayUrl || getPensarGatewayUrl();
  }

  if (!tokenResult) return null;

  const send = (token: string) => {
    const headers: Record<string, string> = {
      Authorization: `Bearer ${token}`,
    };
    if (workspaceId) {
      headers["X-Workspace-Id"] = workspaceId;
    }
    return fetch(`${gatewayUrl}/gateway/validate`, {
      method: "GET",
      headers,
      signal:
        options?.timeoutMs !== undefined
          ? AbortSignal.timeout(options.timeoutMs)
          : undefined,
    });
  };

  let response = await send(tokenResult.token);

  if (response.status === 401 && tokenResult.type === "workos") {
    const refreshed = await refreshTokenAfterUnauthorized(tokenResult.token, {
      workspaceId,
    });
    if (refreshed) {
      await response.body?.cancel().catch(() => {});
      response = await send(refreshed.token);
    }
  }

  if (!response.ok) {
    throw new Error(`Gateway validation failed (${response.status})`);
  }

  const result = (await response.json()) as GatewayValidateResult;

  if (options?.persist !== false && (result.signingKey || result.gatewayUrl)) {
    await config.update({
      gatewaySigningKey: result.signingKey ?? undefined,
      gatewayUrl: result.gatewayUrl ?? undefined,
    });
  }

  return result;
}
