import { authenticationAgentConfig } from "../agents/authentication-agent/config";
import type {
  AuthenticationAgentInput,
  AuthenticationResult,
} from "../agents/authentication-agent/task";
import { createAgentFromConfig } from "../harness/agentRunner";
import { createLogger } from "../logger/structured";
import { scopedLogger } from "../util/lazyLogger";

export type { AuthenticationAgentInput, AuthenticationResult };

const log = scopedLogger(() => createLogger("authentication-agent"));

export async function runAuthenticationAgent(input: AuthenticationAgentInput) {
  const agent = createAgentFromConfig<AuthenticationResult>(
    authenticationAgentConfig,
    input,
    input,
  );

  const result = await agent.consume();

  log.info(
    `Authentication ${result.success ? "succeeded" : "failed"}: ${result.summary}`,
  );
  return result;
}
