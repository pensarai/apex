import { describe, expect, it, vi } from "vitest";

const constructorCalls = vi.hoisted(() => [] as Array<Record<string, unknown>>);

vi.mock("../../harness/offensiveSecurityAgent", () => ({
  OffensiveSecurityAgent: class {
    constructor(input: Record<string, unknown>) {
      constructorCalls.push(input);
    }
  },
}));

import { createAgentFromConfig } from "../../harness/agentRunner";
import { authenticationAgentConfig } from "./config";
import type { AuthenticationAgentInput } from "./task";

const construct = (opts: AuthenticationAgentInput) =>
  createAgentFromConfig(authenticationAgentConfig, opts, opts);

function makeOpts(
  overrides: Partial<AuthenticationAgentInput> = {},
): AuthenticationAgentInput {
  return {
    model: "test-model",
    // biome-ignore lint/suspicious/noExplicitAny: minimal SessionInfo stand-in
    session: { rootPath: "/tmp/session", targets: [] } as any,
    target: "https://app.example.com",
    ...overrides,
  };
}

function build(opts: AuthenticationAgentInput): Record<string, unknown> {
  constructorCalls.length = 0;
  construct(opts);
  return constructorCalls[0]!;
}

describe("authentication-agent — golden prompt/toolset", () => {
  it("keeps the fixed auth toolset and target for a given input", () => {
    const built = build(makeOpts());

    expect(built.activeTools).toEqual([
      "execute_command",
      "complete_authentication",
      "browser_navigate",
      "browser_snapshot",
      "browser_screenshot",
      "computer_use",
      "browser_click",
      "browser_fill",
      "browser_evaluate",
      "browser_console",
      "browser_get_cookies",
      "email_list_inboxes",
      "email_list_messages",
      "email_search_messages",
      "email_get_message",
      "send_email",
      "sms_list_messages",
      "web_search",
      "get_page",
    ]);
    expect(built.target).toBe("https://app.example.com");
  });

  it("includes auth hints and application context in the prompt, unchanged for the same input", () => {
    const prompt = build(
      makeOpts({
        authHints: { authScheme: "form", csrfRequired: true },
        context: "Application: Billing",
      }),
    ).prompt as string;

    expect(prompt).toContain("TARGET: https://app.example.com");
    expect(prompt).toContain("APPLICATION CONTEXT");
    expect(prompt).toContain("Application: Billing");
    expect(prompt).toContain("Auth scheme: form");
    expect(prompt).toContain("CSRF protection detected");
  });

  it("names the environment variables in the prompt, never their values", () => {
    const prompt = build(
      makeOpts({ environmentVariables: { API_TOKEN: "s3cret" } }),
    ).prompt as string;

    expect(prompt).toContain("ENVIRONMENT VARIABLES:");
    expect(prompt).toContain("- API_TOKEN");
    expect(prompt).not.toContain("s3cret");
    expect(build(makeOpts()).prompt).not.toContain("ENVIRONMENT VARIABLES:");
  });

  it("has no step cap and stops once complete_authentication is called", () => {
    const stops = build(makeOpts()).stopWhen as Array<
      (event: { steps: unknown[] }) => boolean
    >;
    const step = (toolName: string) => ({ toolCalls: [{ toolName }] });

    expect(stops).toHaveLength(1);
    expect(stops[0]!({ steps: [step("complete_authentication")] })).toBe(true);
    expect(
      stops[0]!({
        steps: Array.from({ length: 500 }, () => step("web_search")),
      }),
    ).toBe(false);
  });
});

describe("authentication-agent hook forwarding", () => {
  it("forwards sandbox, subagentSpawner, smsInbox and emailAdapterFor — the hooks the pre-A7 constructor dropped", () => {
    constructorCalls.length = 0;

    const sandbox = { kind: "fake-sandbox" };
    const subagentSpawner = { spawnMany: vi.fn() };
    const smsInbox = { reserve: vi.fn(), list: vi.fn() };
    const emailAdapterFor = vi.fn(() => null);
    const extraTools = { extra_tool: {} };

    construct(
      makeOpts({
        // biome-ignore lint/suspicious/noExplicitAny: fake UnifiedSandbox stand-in
        sandbox: sandbox as any,
        // biome-ignore lint/suspicious/noExplicitAny: fake SubagentSpawner stand-in
        subagentSpawner: subagentSpawner as any,
        smsInbox,
        emailAdapterFor,
        // biome-ignore lint/suspicious/noExplicitAny: fake ToolSet stand-in
        extraTools: extraTools as any,
      }),
    );

    expect(constructorCalls).toHaveLength(1);
    const forwarded = constructorCalls[0]!;
    expect(forwarded.sandbox).toBe(sandbox);
    expect(forwarded.subagentSpawner).toBe(subagentSpawner);
    expect(forwarded.smsInbox).toBe(smsInbox);
    expect(forwarded.emailAdapterFor).toBe(emailAdapterFor);
    expect(forwarded.extraTools).toEqual(extraTools);
  });
});
