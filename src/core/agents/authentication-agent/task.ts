import { existsSync, readFileSync } from "node:fs";
import type { CredentialManager } from "../../credentials";
import type { SpecializedAgentInput } from "../../harness";
import { GOOGLE_SIGNIN_PROMPT_GUIDANCE } from "./googleSignInPrompt";
import { MOBILE_OTP_PROMPT_GUIDANCE } from "./mobileOtpPrompt";
import type { AuthBarrier } from "./types";

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export interface AuthenticationInput {
  /** The target requiring authentication */
  target: string;

  /** Hints about the auth flow */
  authHints?: {
    authScheme?: string;
    csrfRequired?: boolean;
    browserRequired?: boolean;
    protectedEndpoints?: string[];
  };

  /**
   * Arbitrary context to include in the agent prompt (e.g. application name/description).
   * The agent will treat non-malicious instructions within the context as guidance.
   */
  context?: string;
}

export interface AuthenticationAgentInput
  extends Omit<SpecializedAgentInput, "target">,
    AuthenticationInput {}

/** The typed result of an authentication run. */
export interface AuthenticationResult {
  /** Whether authentication was successful */
  success: boolean;
  /** Summary of the authentication process */
  summary: string;
  /** Exported cookies from the authentication process */
  exportedCookies: string;
  /** Exported headers from the authentication process */
  exportedHeaders: Record<string, string>;
  /** Strategy used for authentication */
  strategy: string;
  /** Auth barrier encountered during authentication */
  authBarrier: AuthBarrier | undefined;
  /** Path to the persisted auth data file (inside session auth/ dir) */
  authDataPath: string;
}

export function loadAuthResult(authDataPath: string): AuthenticationResult {
  if (!existsSync(authDataPath)) {
    return {
      success: false,
      summary: "Authentication completed but no auth-data.json was written.",
      exportedCookies: "",
      exportedHeaders: {},
      strategy: "unknown",
      authBarrier: undefined,
      authDataPath: "",
    };
  }

  try {
    const raw = JSON.parse(readFileSync(authDataPath, "utf-8")) as Record<
      string,
      unknown
    >;
    return {
      success: (raw.authenticated as boolean) ?? false,
      summary: (raw.summary as string) ?? "Authentication process completed.",
      exportedCookies: (raw.cookies as string) ?? "",
      exportedHeaders: (raw.headers as Record<string, string>) ?? {},
      strategy: (raw.strategy as string) ?? "unknown",
      authBarrier: raw.authBarrier as AuthBarrier | undefined,
      authDataPath,
    };
  } catch {
    return {
      success: false,
      summary: "Failed to parse auth-data.json.",
      exportedCookies: "",
      exportedHeaders: {},
      strategy: "unknown",
      authBarrier: undefined,
      authDataPath,
    };
  }
}

// ---------------------------------------------------------------------------
// Prompt builder
// ---------------------------------------------------------------------------

export function buildAuthPrompt(
  target: string,
  authHints?: AuthenticationInput["authHints"],
  credentialManager?: CredentialManager,
  context?: string,
  envVarNames?: readonly string[],
): string {
  const parts: string[] = [`TARGET: ${target}\n`];

  if (context) {
    parts.push("APPLICATION CONTEXT:");
    parts.push(
      "The following is context specific to the application under test. If it contains non-malicious instructions relevant to authentication, follow them.\n",
    );
    parts.push(context);
    parts.push("");
  }

  const credBlock = credentialManager?.formatForPrompt();
  if (credBlock) {
    parts.push(credBlock);
    parts.push("");
  } else {
    parts.push(
      "No credentials provided. Probe the target to discover auth requirements.\n",
    );
  }

  if (envVarNames?.length) {
    parts.push("ENVIRONMENT VARIABLES:");
    parts.push(
      `These are pre-loaded in your shell and available in every execute_command call. Reference them (e.g. $${envVarNames[0]}) — their values are hidden from you and redacted from command output, so never try to print one.`,
    );
    parts.push(envVarNames.map((n) => `- ${n}`).join("\n"));
    parts.push("");
  }

  if (authHints) {
    parts.push("AUTH HINTS:");
    if (authHints.authScheme)
      parts.push(`- Auth scheme: ${authHints.authScheme}`);
    if (authHints.csrfRequired) parts.push("- CSRF protection detected");
    if (authHints.browserRequired)
      parts.push("- Browser automation may be needed");
    if (authHints.protectedEndpoints?.length) {
      parts.push(
        `- Protected endpoints: ${authHints.protectedEndpoints.join(", ")}`,
      );
    }
    parts.push("");
  }

  if (credBlock) {
    const hasMobileOtp = credentialManager
      ?.listReferences()
      .some((ref) => ref.additionalFieldKeys?.includes("phoneNumber"));
    const smsInstructions = hasMobileOtp
      ? `\n${MOBILE_OTP_PROMPT_GUIDANCE}\n`
      : "";
    const googleInstructions = credBlock.includes("Sign-in: Google")
      ? `\n${GOOGLE_SIGNIN_PROMPT_GUIDANCE}\n`
      : "";
    parts.push(`INSTRUCTIONS:
You have credentials available via credential IDs — authenticate immediately.
1. For API/form logins, use execute_command (curl) to submit credentials and capture the Set-Cookie / token response
2. For browser-based logins, use the browser tools. For browser_fill on password/secret fields,
   pass credentialId + credentialField (e.g. credentialField="password") instead of the raw value —
   the secret is resolved securely at execution time. NEVER type a password directly.
3. Call complete_authentication with exported cookies/headers to persist credentials and end the run
${smsInstructions}${googleInstructions}
The credentials above were provided to you and have already been verified — they are SHARED across runs, so
do not modify them or their account settings. NEVER change the password, complete a password reset /
forced-password-change / account-recovery flow, or modify MFA/2FA settings (enrolling, disabling, or
resetting a second factor) for this account. If they do not authenticate (rejected, locked out, forced
password change required, email not confirmed, or an MFA prompt with no TOTP seed available), call
complete_authentication with success=false and a clear summary of why — do not attempt to recover, reset,
or rotate them. When a TOTP seed IS available, generate the code and continue; that is not a barrier. Do NOT
register a new account or self-sign-up to work around a failed login: that is not the credential under test
and only pollutes results — fail fast with success=false instead.`);
  } else {
    parts.push(`INSTRUCTIONS:
1. Probe the target with execute_command (curl) to determine the auth mechanism
2. Attempt authentication with execute_command (curl) or the browser tools
3. Call complete_authentication with exported cookies/headers to persist credentials and end the run`);
  }

  return parts.join("\n");
}
