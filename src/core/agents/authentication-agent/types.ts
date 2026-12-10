/**
 * Authentication subagent types: the barrier a run reports and the credentials
 * a caller supplies.
 */

export const AUTH_BARRIER_TYPES = [
  "captcha",
  "mfa",
  "oauth_consent",
  "rate_limit",
  "invite_code",
  "admin_approval",
  "email_verification",
  "phone_verification",
  "unknown",
] as const;

export type AuthBarrierType = (typeof AUTH_BARRIER_TYPES)[number];

/**
 * Authentication barrier information
 */
export interface AuthBarrier {
  type: AuthBarrierType;
  details: string;
  loginUrl?: string;
}

/**
 * Credentials for authentication
 */
export interface AuthCredentials {
  username?: string;
  password?: string;
  apiKey?: string;
  loginUrl?: string;
  additionalFields?: Record<string, string>;

  /** Role associated with this credential (e.g., "admin", "user") */
  role?: string;
  /** Additional context about this credential (e.g., how/where to use it) */
  context?: string;

  /**
   * Pre-existing tokens to verify/use directly (bypasses login flow)
   * If provided, the agent will first try to verify these grant access
   */
  tokens?: {
    /** Bearer/JWT token to use in Authorization header */
    bearerToken?: string;
    /** Session cookie(s) to use directly */
    cookies?: string;
    /** Session ID or token value */
    sessionToken?: string;
    /** Custom headers to include with requests (e.g., X-API-Key, X-Auth-Token) */
    customHeaders?: Record<string, string>;
  };
}
