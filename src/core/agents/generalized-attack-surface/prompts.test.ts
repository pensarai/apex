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
    expect(buildCredentialsBlock(undefined, undefined)).toBe("");
    expect(buildCredentialsBlock("", undefined)).toBe("");
  });

  it("lists credential references as context, never the secret, and does not send recon to log in", () => {
    const manager = new CredentialManager();
    manager.add({
      id: "cred-1",
      username: "admin@acme.example",
      password: "hunter2-secret",
      loginUrl: "https://app.acme.example/login",
    });
    const block = buildCredentialsBlock(
      manager.formatForPrompt(),
      "Use the SSO button.",
    );
    expect(block).toContain("cred-1");
    expect(block).toContain("https://app.acme.example/login");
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
      buildCredentialsBlock(manager.formatForPrompt(), "Use the SSO button."),
    ).toMatchSnapshot();
  });
});
