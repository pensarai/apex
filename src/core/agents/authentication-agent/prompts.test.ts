import { describe, expect, it } from "vitest";
import type { CredentialManager } from "../../credentials";
import { AUTH_SUBAGENT_SYSTEM_PROMPT } from "./prompts";
import { buildAuthPrompt } from "./task";

function manager(block: string, additionalFieldKeys: string[] = []) {
  return {
    formatForPrompt: () => block,
    listReferences: () => [{ additionalFieldKeys }],
  } as unknown as CredentialManager;
}

describe("authentication prompts", () => {
  it("keeps the provided-credential limits and the session export rule in the system prompt", () => {
    expect(AUTH_SUBAGENT_SYSTEM_PROMPT).toContain(
      "you MUST pass exportedCookies and exportedHeaders",
    );
    expect(AUTH_SUBAGENT_SYSTEM_PROMPT).toContain(
      "Do NOT register a new account",
    );
    expect(AUTH_SUBAGENT_SYSTEM_PROMPT).toContain("modifying MFA/2FA settings");
    expect(AUTH_SUBAGENT_SYSTEM_PROMPT).toContain("os.environ['<ENV_VAR>']");
  });

  it("sends mobile OTP guidance only when a credential has a phone number", () => {
    expect(AUTH_SUBAGENT_SYSTEM_PROMPT).not.toContain("sms-passwordless");
    expect(
      buildAuthPrompt("https://t", undefined, manager("creds")),
    ).not.toContain("sms-passwordless");
    const task = buildAuthPrompt(
      "https://t",
      undefined,
      manager("creds", ["phoneNumber"]),
    );
    expect(task).toContain(
      "`sms-passwordless`: `phoneNumber` is the login identifier",
    );
    expect(task).toContain("Make at most two separate reservation attempts");
  });

  it("sends Sign in with Google guidance only when a credential is marked for it", () => {
    expect(AUTH_SUBAGENT_SYSTEM_PROMPT).not.toContain("accounts.google.com");
    const task = buildAuthPrompt(
      "https://t",
      undefined,
      manager("creds\n  Sign-in: Google — click the target's Google button"),
    );
    expect(task).toContain(
      "Do NOT fill the target's native username or password form",
    );
    expect(task).toContain("Google employee ID");
  });
});
