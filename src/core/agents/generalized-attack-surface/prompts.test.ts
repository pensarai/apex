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
    expect(root).toContain(
      "names the flow it belongs to at the start of its title",
    );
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

describe("recon swarm guidance", () => {
  const root = GENERALIZED_ATTACK_SURFACE_SYSTEM_PROMPT;

  it("makes the lead an orchestrator of two phases, map then threat model", () => {
    expect(root).toContain("You orchestrate.");
    expect(root).not.toContain("You drive the whole process");
    expect(root.indexOf("PHASE 1. MAP THE WHOLE SYSTEM")).toBeGreaterThan(-1);
    expect(
      root.indexOf("PHASE 2. THREAT-MODEL THE WHOLE SYSTEM WITH A SWARM"),
    ).toBeGreaterThan(root.indexOf("7. CLOSE THE MAP"));
    expect(root).toContain("You do not write the threat model yourself");
    expect(root).not.toContain("Keep small or tightly coupled work");
  });

  it("frames the threat model from crown jewels, the perimeter, actors and assumed boundaries", () => {
    for (const part of [
      "- Crown jewels:",
      "- The perimeter and the zones behind it:",
      "- Actors:",
      "- Assumed boundaries:",
      "trust nobody wrote down",
      "Components are not items on this list",
      "- The work list,",
      "between a sandbox and its host",
    ])
      expect(root).toContain(part);
  });

  it("treats threats as hypotheses and checks the map's structure once", () => {
    for (const part of [
      "A threat is a risk to test, not a finding",
      "Do not send a threat back for being unproven",
      "Do not retire a threat because it is unproven",
      "CHECK THE MAP'S STRUCTURE, ONCE",
      "Do not check the corrections again",
    ])
      expect(root).toContain(part);
    expect(RECON_WORKER_SYSTEM_PROMPT).toContain(
      "it does not have to be proven",
    );
  });

  it("hands every work-list item to its own worker, by kind", () => {
    expect(root).toContain("HAND OUT EVERY ITEM, ONE WORKER EACH");
    for (const kind of [
      "- Crown jewel and actor:",
      "- Assumed boundary:",
      "- Foothold:",
      "- User flow:",
      "- Subject:",
    ])
      expect(root).toContain(kind);
  });

  it("joins threats into paths and sends follow-up waves until nothing new returns", () => {
    expect(root).toContain("COMBINE, THEN SEND MORE");
    expect(root).toContain("Path workers run alongside the threat workers");
    expect(root).toContain("recorded with document_attack_path");
    expect(root).toContain("Repeat until a wave returns nothing new");
    expect(root).toContain("every crown jewel has a threat from each actor");
  });

  it("gives the worker a threat-modeling method for each kind of item", () => {
    const worker = RECON_WORKER_SYSTEM_PROMPT;
    for (const part of [
      "Understand before you list",
      "Work from actors, not from a list of vulnerability types",
      "Set assumption on every threat",
      "An interior component",
      "For an assumed boundary",
      "For a crown jewel and an actor, work backwards",
      "For a foothold, assume the component is the attacker's",
      "what they hold afterwards",
    ])
      expect(worker).toContain(part);
    expect(worker).not.toContain("Be concise");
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
