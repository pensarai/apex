import { describe, expect, it } from "vitest";
import {
  GENERALIZED_ATTACK_SURFACE_TOOLS,
  RECON_WORKER_TOOLS,
} from "../../attack-surface/reconToolset";
import { CredentialManager } from "../../credentials/manager";
import { threatFields } from "../../tools/topologyRecordSchemas";
import { RECON_WORKER_SYSTEM_PROMPT } from "../recon-worker/prompts";
import {
  buildCredentialsBlock,
  buildGeneralizedAttackSurfacePrompt,
  GENERALIZED_ATTACK_SURFACE_SYSTEM_PROMPT,
} from "./prompts";

describe("buildCredentialsBlock", () => {
  it("is empty without credentials", () => {
    expect(buildCredentialsBlock([], undefined)).toBe("");
  });

  it("lists each credential's role, type and sign-in method as context, never a secret, and does not send recon to log in", () => {
    const manager = new CredentialManager();
    manager.add({
      id: "cred-1",
      role: "admin",
      username: "admin@acme.example",
      password: "hunter2-secret",
      loginUrl: "https://app.acme.example/login",
    });
    manager.add({ role: "service", tokens: { bearerToken: "tok-secret" } });
    manager.add({
      role: "edge",
      tokens: { customHeaders: { "X-Edge-Key": "hdr-secret" } },
    });
    manager.add({
      role: "operator",
      username: "ops@acme.example",
      password: "pw-secret",
      additionalFields: { phoneNumber: "+15550100", authMethod: "sms-mfa" },
    });
    manager.add({
      role: "staff",
      username: "a@acme.example",
      googleSignIn: true,
    });
    const block = buildCredentialsBlock(
      manager.listReferences(),
      "Use the SSO button.",
    );
    expect(block).toContain(
      "- Role: admin; Type: username-password; Username: admin@acme.example; Login URL: https://app.acme.example/login",
    );
    expect(block).toContain("- Role: service; Type: bearer-token");
    expect(block).toContain(
      "- Role: edge; Type: custom-headers; Headers: X-Edge-Key",
    );
    expect(block).toContain("Sign-in: Mobile OTP (sms-mfa)");
    expect(block).toContain("Sign-in: Sign in with Google");
    expect(block).not.toMatch(
      /hunter2-secret|tok-secret|hdr-secret|pw-secret|\+15550100|browser_fill|credentialId/,
    );
    expect(block).toContain(
      "They are context for the analysis; recon does not log in with them",
    );
    expect(block).not.toContain("Log in with each credential");
    expect(block).toContain("Use the SSO button.");
    expect(block).not.toContain("hunter2-secret");
    expect(
      buildGeneralizedAttackSurfacePrompt(
        ["https://app.acme.example"],
        [],
        undefined,
        undefined,
        undefined,
        block,
      ),
    ).toContain("## Credentials");
  });
});

describe("client artifacts", () => {
  const artifacts = [
    {
      id: "art_1",
      name: "Shop",
      platform: "android",
      path: "uploads/shop.apk",
    },
  ];

  it("lists each uploaded binary and how to map it", () => {
    const prompt = buildGeneralizedAttackSurfacePrompt(
      ["https://app.acme.example"],
      [],
      undefined,
      undefined,
      undefined,
      undefined,
      artifacts,
    );
    expect(prompt).toContain("## Client artifacts");
    expect(prompt).toContain("Shop (android), id art_1: uploads/shop.apk");
    expect(prompt).toContain("user-device boundary");
    expect(prompt).toContain("`artifact` field");
  });

  it("adds nothing without artifacts", () => {
    expect(
      buildGeneralizedAttackSurfacePrompt(["https://a.example"], [], undefined),
    ).not.toContain("Client artifacts");
  });
});

describe("recon map guidance", () => {
  it("maps domainless components on an attack path, both ends of a queue, and threats per user flow, and reads the skill", () => {
    const root = GENERALIZED_ATTACK_SURFACE_SYSTEM_PROMPT;
    expect(root).toContain(
      "A component with no domain of its own is on an attack path",
    );
    expect(root).toContain(
      "both the producer's flow into the queue and the worker's flow",
    );
    expect(root).toContain("name the flow at the start of the threat's title");
    expect(root).toContain("read the pensar-attack-surface skill first");
    expect(RECON_WORKER_SYSTEM_PROMPT).toContain(
      "read the pensar-attack-surface skill first",
    );
    expect(RECON_WORKER_SYSTEM_PROMPT).toContain("Name the business user flow");
    expect(GENERALIZED_ATTACK_SURFACE_TOOLS).toContain("read_skill");
    expect(threatFields.title.description).toContain(
      "starts with the business user flow",
    );
    expect(threatFields.scenario.description).toContain(
      "trust boundaries the flow crosses",
    );
    expect(RECON_WORKER_TOOLS).toContain("read_skill");
  });
});

describe("recon depth guidance", () => {
  it("threat-models from both directions, per user flow and per component, without padding", () => {
    const root = GENERALIZED_ATTACK_SURFACE_SYSTEM_PROMPT;
    expect(root).toContain(
      "THREAT-MODEL EVERY USER FLOW AND EVERY COMPONENT, IN DEPTH",
    );
    expect(root).toContain("- By user flow:");
    expect(root).toContain("- By component:");
    expect(root).toContain("Be thorough without padding");
  });

  it("fans out whenever there is more than a small amount of independent work", () => {
    const root = GENERALIZED_ATTACK_SURFACE_SYSTEM_PROMPT;
    expect(root).not.toContain("FAN OUT when useful");
    expect(root).toContain(
      "whenever there is more than a small amount of it that splits into independent parts",
    );
    expect(root).toContain("Keep small or tightly coupled work");
  });
});

// A change to what recon is told shows up here as a reviewable diff.
describe("recon prompt snapshots", () => {
  it("system prompts", () => {
    expect(GENERALIZED_ATTACK_SURFACE_SYSTEM_PROMPT).toMatchSnapshot("lead");
    expect(RECON_WORKER_SYSTEM_PROMPT).toMatchSnapshot("worker");
  });

  it("credentials block", () => {
    const manager = new CredentialManager();
    manager.add({
      id: "cred-1",
      label: "Tenant admin",
      role: "admin",
      username: "admin@acme.example",
      loginUrl: "https://app.acme.example/login",
    });
    expect(
      buildCredentialsBlock(manager.listReferences(), "Use the SSO button."),
    ).toMatchSnapshot();
  });
});
