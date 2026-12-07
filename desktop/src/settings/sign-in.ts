import { createHash, randomBytes } from "node:crypto";
import { z } from "zod";
import { createLogger } from "../../../src/core/logger/structured";
import type { BrowserSignInMethod } from "./contract";

const desktopConfig = z.object({
  desktopAuth: z.literal(true),
  workosClientId: z.string().min(1),
  desktopOrganizationSelection: z.boolean().optional(),
});
const workosTokens = z.object({
  access_token: z.string().min(1),
  refresh_token: z.string().min(1),
});
const desktopTokens = z.object({
  accessToken: z.string().min(1),
  refreshToken: z.string().min(1),
});

export async function getDesktopSignInConfig(
  apiUrl: string,
  signal: AbortSignal,
) {
  try {
    const response = await fetch(`${apiUrl}/api/cli/config`, {
      signal: AbortSignal.any([signal, AbortSignal.timeout(5000)]),
    });
    if (!response.ok) return;
    const parsed = desktopConfig.safeParse(await response.json());
    if (parsed.success) return parsed.data;
  } catch {
    signal.throwIfAborted();
  }
}

export async function emailSignIn(
  apiUrl: string,
  request:
    | { action: "send"; email: string }
    | { action: "verify"; email: string; code: string },
  signal: AbortSignal,
) {
  const response = await fetch(`${apiUrl}/api/cli/desktop-email-auth`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(request),
    signal: AbortSignal.any([signal, AbortSignal.timeout(15_000)]),
  });
  switch (response.status) {
    case 204:
      return { stage: "sent" } as const;
    case 200:
      return {
        stage: "authenticated",
        ...desktopTokens.parse(await response.json()),
      } as const;
    case 401:
      return { stage: "invalid" } as const;
    case 403: {
      const result: unknown = await response.json().catch(() => null);
      if (
        z.object({ error: z.literal("browser_required") }).safeParse(result)
          .success
      ) {
        return { stage: "browser-required" } as const;
      }
      throw new Error("Connect to the staging VPN and try again.");
    }
    case 429:
      throw new Error("Too many attempts. Wait a minute and try again.");
    default:
      throw new Error(
        "Email sign-in is unavailable. Try again or sign in with another method.",
      );
  }
}

const browserProviders = {
  google: "GoogleOAuth",
  github: "GitHubOAuth",
  sso: "authkit",
} as const satisfies Record<BrowserSignInMethod, string>;

type BrowserProvider = (typeof browserProviders)[BrowserSignInMethod];

const authLog = createLogger("desktop-auth");
const errorIdentifier = z.string().regex(/^[a-z][a-z0-9_]{0,63}$/i);
const exchangeError = z.object({
  error: errorIdentifier.optional().catch(undefined),
  code: errorIdentifier.optional().catch(undefined),
});
const organizationChallenge = z.object({
  pending_authentication_token: z.string().min(1),
  organizations: z
    .array(z.object({ id: z.string().min(1), name: z.string().min(1) }))
    .min(1),
});
export type OrganizationChallenge = z.infer<typeof organizationChallenge>;

export async function completeOrganizationSelection(
  apiUrl: string,
  challenge: OrganizationChallenge,
  organizationId: string,
  signal: AbortSignal,
) {
  const response = await fetch(`${apiUrl}/api/cli/desktop-email-auth`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      action: "select-organization",
      organizationId,
      pendingAuthenticationToken: challenge.pending_authentication_token,
    }),
    signal: AbortSignal.any([signal, AbortSignal.timeout(15_000)]),
  });
  if (response.status === 401)
    throw new Error("That workspace sign-in expired. Start sign-in again.");
  if (response.status === 403)
    throw new Error("Connect to the staging VPN and try again.");
  if (response.status === 429)
    throw new Error("Too many attempts. Wait a minute and try again.");
  if (!response.ok) throw new Error("Couldn’t finish signing in to Pensar.");
  return desktopTokens.parse(await response.json());
}

export async function signInInBrowser(
  clientId: string,
  method: BrowserSignInMethod,
  email: string | undefined,
  open: (url: string) => void,
  signal: AbortSignal,
  selectOrganizationInApex = false,
) {
  const provider = browserProviders[method];
  const providers: BrowserProvider[] =
    provider === "authkit" ? [provider] : [provider, "authkit"];
  for (const attempt of providers) {
    const tokens = await completeBrowserSignIn(
      clientId,
      attempt,
      email,
      open,
      signal,
      selectOrganizationInApex,
    );
    if (tokens) return tokens;
  }
  throw new Error(
    "Pensar still needs an organization choice. Start sign-in again.",
  );
}

async function completeBrowserSignIn(
  clientId: string,
  provider: BrowserProvider,
  email: string | undefined,
  open: (url: string) => void,
  signal: AbortSignal,
  selectOrganizationInApex: boolean,
) {
  const timeout = AbortSignal.timeout(5 * 60_000);
  const session = AbortSignal.any([signal, timeout]);
  const nonce = randomBytes(32).toString("base64url");
  const verifier = randomBytes(32).toString("base64url");
  const callback = Promise.withResolvers<URL>();
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(request) {
      const url = new URL(request.url);
      if (request.method !== "GET" || url.pathname !== "/auth/callback") {
        return new Response("Not found", { status: 404 });
      }
      if (url.searchParams.get("state") !== nonce) {
        return new Response("Invalid sign-in request", { status: 400 });
      }
      callback.resolve(url);
      return new Response("Return to Apex to finish signing in.", {
        headers: {
          "Cache-Control": "no-store",
          "Referrer-Policy": "no-referrer",
        },
      });
    },
  });
  const abort = () =>
    callback.reject(new Error("Browser sign-in timed out. Try again."));
  session.addEventListener("abort", abort, { once: true });
  try {
    session.throwIfAborted();
    const redirectUri = `http://127.0.0.1:${server.port}/auth/callback`;
    const url = new URL("https://api.workos.com/user_management/authorize");
    url.search = new URLSearchParams({
      client_id: clientId,
      response_type: "code",
      redirect_uri: redirectUri,
      provider,
      code_challenge_method: "S256",
      code_challenge: createHash("sha256").update(verifier).digest("base64url"),
      state: nonce,
      ...(provider === "authkit" && email ? { login_hint: email } : {}),
    }).toString();
    open(url.href);
    const result = await callback.promise;
    const code = result.searchParams.get("code");
    const callbackError = result.searchParams.get("error");
    if (!code || callbackError) {
      const reason = errorIdentifier.safeParse(callbackError);
      authLog.warn("Browser authorization did not return a code", {
        provider,
        reason: reason.success ? reason.data : undefined,
      });
      throw new Error(
        callbackError === "access_denied"
          ? "Sign-in was declined in your browser. Try again or choose another method."
          : "The browser didn’t return a sign-in code. Start sign-in again in Apex.",
      );
    }
    const response = await fetch(
      "https://api.workos.com/user_management/authenticate",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client_id: clientId,
          grant_type: "authorization_code",
          code,
          code_verifier: verifier,
        }),
        signal: session,
      },
    );
    if (!response.ok) {
      const body: unknown = await response.json().catch(() => undefined);
      const failure = exchangeError.safeParse(body);
      const reason = failure.success
        ? (failure.data.code ?? failure.data.error)
        : undefined;
      authLog.warn("Browser sign-in code exchange failed", {
        provider,
        status: response.status,
        reason,
      });
      if (
        response.status === 403 &&
        reason === "organization_selection_required"
      ) {
        if (!selectOrganizationInApex) return;
        const challenge = organizationChallenge.safeParse(body);
        if (challenge.success)
          return {
            stage: "organization-required",
            challenge: challenge.data,
          } as const;
      }
      throw new Error(
        "Your browser returned to Apex, but Pensar couldn’t start a session. Start sign-in again.",
      );
    }
    const tokens = workosTokens.parse(await response.json());
    return {
      stage: "authenticated" as const,
      accessToken: tokens.access_token,
      refreshToken: tokens.refresh_token,
    };
  } finally {
    session.removeEventListener("abort", abort);
    await server.stop();
  }
}
