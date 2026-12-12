import type { SpecializedAgentInput } from "../../../harness";
import { AgentRuntime } from "../../../harness/agentRuntime";
import { nativeAgentDefinition } from "../../../harness/agentSpawn";
import type { AgentDefinition } from "../../../harness/defineAgent";
import { createLogger } from "../../../logger/structured";
import { scopedLogger } from "../../../util/lazyLogger";
import { authenticationAgentConfig } from "../../authentication-agent/config";
import type {
  AuthenticationInput,
  AuthenticationResult,
} from "../../authentication-agent/task";

export type { AuthenticationResult };

const log = scopedLogger(() => createLogger("authentication-agent"));

export interface AuthenticationAgentInput
  extends Omit<SpecializedAgentInput, "target">,
    AuthenticationInput {}

/**
 * An authentication-focused specialisation of {@link OffensiveSecurityAgent}.
 *
 * Credentials are managed automatically via the session's
 * {@link CredentialManager} — the agent never sees raw secrets.
 * Create the session with `authCredentials` and the credential manager
 * is provisioned for you.
 *
 * `consume()` returns an {@link AuthenticationResult}.
 *
 * @example
 * ```ts
 * const session = await sessions.create({
 *   name: "Auth test",
 *   targets: ["https://example.com"],
 *   config: {
 *     authCredentials: { username: "admin", password: "admin",
 *                        loginUrl: "https://example.com/login" },
 *   },
 * });
 *
 * const agent = new AuthenticationAgent({
 *   target: "https://example.com",
 *   model: "claude-sonnet-4-20250514",
 *   session, // credential manager is auto-provisioned
 * });
 *
 * const { success, summary } = await agent.consume({
 *   onTextDelta: (d) => process.stdout.write(d.text),
 * });
 * ```
 */
export class AuthenticationAgent extends AgentRuntime<
  AuthenticationAgentInput,
  AuthenticationResult,
  unknown
> {
  constructor(opts: AuthenticationAgentInput) {
    super(
      nativeAgentDefinition(
        authenticationAgentConfig,
        opts,
        "",
      ) as unknown as AgentDefinition<
        AuthenticationAgentInput,
        AuthenticationResult,
        unknown
      >,
      opts,
    );
  }
}

// ---------------------------------------------------------------------------
// Convenience runner
// ---------------------------------------------------------------------------

export async function runAuthenticationAgent(input: AuthenticationAgentInput) {
  const agent = new AuthenticationAgent(input);

  const result = await agent.consume();

  log.info(
    `Authentication ${result.success ? "succeeded" : "failed"}: ${result.summary}`,
  );
  return result;
}
