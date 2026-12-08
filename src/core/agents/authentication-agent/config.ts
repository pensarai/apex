import { join } from "node:path";
import { hasToolCall } from "ai";
import { z } from "zod";
import {
  type AgentRunContext,
  type ApexNames,
  defineAgentConfig,
} from "../../registry/agentConfig";
import { AUTH_SUBAGENT_SYSTEM_PROMPT } from "../specialized/authenticationAgent/prompts";
import { browserEngineForGoogleSignIn } from "../specialized/googleSignInPrompt";
import {
  type AuthenticationInput,
  type AuthenticationResult,
  buildAuthPrompt,
  loadAuthResult,
} from "./task";

export const AUTH_TOOLS = [
  // Auth flow tools
  "execute_command",
  "complete_authentication",
  // Browser automation for login forms, OAuth, SPA auth
  "browser_navigate",
  "browser_snapshot",
  "browser_screenshot",
  "computer_use",
  "browser_click",
  "browser_fill",
  "browser_evaluate",
  "browser_console",
  "browser_get_cookies",
  // Email tools (filtered out by base class when no inboxes configured)
  "email_list_inboxes",
  "email_list_messages",
  "email_search_messages",
  "email_get_message",
  // Send email (filtered out by base class when no SMTP configured)
  "send_email",
  // Mobile OTP list (filtered out by base class when no Mobile OTP cred)
  "sms_list_messages",
  // Web search tools — look up auth bypass techniques, default credentials
  "web_search",
  "get_page",
] as const;

export const AuthenticationInputSchema: z.ZodType<AuthenticationInput> =
  z.object({
    target: z.string().describe("The target requiring authentication"),
    authHints: z
      .object({
        authScheme: z.string().optional(),
        csrfRequired: z.boolean().optional(),
        browserRequired: z.boolean().optional(),
        protectedEndpoints: z.array(z.string()).optional(),
      })
      .optional()
      .describe("Hints about the auth flow"),
    context: z
      .string()
      .optional()
      .describe("Application context, treated as guidance"),
  });

function requireRun(run: AgentRunContext | undefined): AgentRunContext {
  if (!run) throw new Error("authentication-agent needs a run context");
  return run;
}

/** No step cap: the run ends when `complete_authentication` is called. */
export const authenticationAgentConfig = defineAgentConfig<
  ApexNames,
  AuthenticationInput,
  AuthenticationResult
>({
  name: "authentication-agent",
  description:
    "Logs in to a target through its real auth flow and exports the resulting cookies and headers.",
  input: AuthenticationInputSchema,
  prompt: {
    system: AUTH_SUBAGENT_SYSTEM_PROMPT,
    task: (input, run) =>
      buildAuthPrompt(
        input.target,
        input.authHints,
        requireRun(run).session.credentialManager,
        input.context,
        requireRun(run).environmentVariableNames,
      ),
  },
  tools: AUTH_TOOLS,
  skills: [],
  connectors: "none",
  limits: {},
  hooks: {
    target: (input) => input.target,
    browserEngine: (_input, run) =>
      browserEngineForGoogleSignIn(
        requireRun(run).session.credentialManager?.hasGoogleSignIn() === true,
      ),
    stopWhen: () => hasToolCall("complete_authentication"),
    resolveResult: (_input, _answer, _stream, run) =>
      loadAuthResult(
        join(requireRun(run).session.rootPath, "auth", "auth-data.json"),
      ),
  },
});
