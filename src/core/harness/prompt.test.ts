import { describe, expect, it } from "vitest";
import { buildBaseSystemPrompt, buildSessionWorkspaceSection } from "./prompt";

describe("unconfined workspace guidance", () => {
  const session = {
    rootPath: "/tmp/apex-unconfined-prompt",
    findingsPath: "/tmp/apex-unconfined-prompt/findings",
    pocsPath: "/tmp/apex-unconfined-prompt/pocs",
    scratchpadPath: "/tmp/apex-unconfined-prompt/scratchpad",
    logsPath: "/tmp/apex-unconfined-prompt/logs",
  };

  it("keeps session-relative guidance for agents without a file workspace", () => {
    const prompt = buildSessionWorkspaceSection(session, session.rootPath, []);
    expect(prompt).toContain("Use relative paths for everything");
    expect(prompt).toContain("temporary scripts");
    expect(prompt).not.toContain("Native file tools are confined");
  });

  it("keeps the project cwd separate from session artifacts", () => {
    const prompt = buildSessionWorkspaceSection(session, "/project", []);
    expect(prompt).toContain(
      "Your shell starts in the user's project directory: /project",
    );
    expect(prompt).toContain(
      `Session artifacts are stored separately at ${session.rootPath}`,
    );
    expect(prompt).not.toContain("Native file tools are confined");
  });
});

describe("buildBaseSystemPrompt workspace management", () => {
  const prompt = buildBaseSystemPrompt();

  it("routes explicit authenticated workspace mutations to in-process tools", () => {
    expect(prompt).toContain("**create_workspace_domain**");
    expect(prompt).toContain("**create_workspace_app**");
    expect(prompt).toContain("**update_workspace_app**");
    expect(prompt).toContain("**create_workspace_endpoint**");
    expect(prompt).toContain("**update_workspace_endpoint**");
    expect(prompt).toContain(
      "do not invoke a separate `pensar apps` binary through the shell",
    );
    expect(prompt).toContain(
      "An explicit request for a specific workspace mutation is confirmation",
    );
    expect(prompt).toContain(
      "do not ask for a second conversational confirmation",
    );
    expect(prompt).toContain(
      "run `/login` in Apex or the local checkout's `bun src/cli.ts login`",
    );
    expect(prompt).toContain(
      "A non-HTTP transport classification does not add RPC metadata or make an endpoint scan-ready",
    );
  });

  it("keeps session discovery tools separate from workspace mutations", () => {
    expect(prompt).toContain(
      "This does not update the authenticated Pensar workspace",
    );
    expect(prompt).toContain(
      "Do not substitute `document_app`, `document_endpoint`, shell-based `pensar apps` commands, attack-surface discovery, or threat-model generation",
    );
  });

  it("treats an imported threat model as workspace source data", () => {
    expect(prompt).toContain(
      "treat it as source data rather than a request to generate another threat model",
    );
  });
});

describe("target resource cleanup", () => {
  it("tells the operator agent to tear down what it creates and report leftovers", () => {
    for (const findingPolicy of ["native", "external"] as const) {
      const prompt = buildBaseSystemPrompt({ findingPolicy });
      expect(prompt).toContain("Clean up what you create on a target.");
      expect(prompt).toContain("tear it down with the same credentials");
      expect(prompt).toContain(
        "tell the user what was left, where, and how to remove it",
      );
    }
  });
});

describe("finding PoC guidance", () => {
  it("routes PoCs that send URLs as data to HTTP PoCs", () => {
    const prompt = buildBaseSystemPrompt();
    expect(prompt).toContain(
      'use `pocType: "http"` with `pocRequests` instead of a script',
    );
    expect(prompt).toContain("Only each request's `url` is scope-checked");
  });

  it("leaves the HTTP PoC rule out when findings go to the caller", () => {
    expect(buildBaseSystemPrompt({ findingPolicy: "external" })).not.toContain(
      "pocRequests",
    );
  });
});

describe("external finding policy prompts", () => {
  const session = {
    rootPath: "/tmp/apex-external-prompt",
    findingsPath: "/tmp/apex-external-prompt/findings",
    pocsPath: "/tmp/apex-external-prompt/pocs",
    scratchpadPath: "/tmp/apex-external-prompt/scratchpad",
    logsPath: "/tmp/apex-external-prompt/logs",
  };

  it("keeps exploration guidance without directing an unavailable finding tool", () => {
    const prompt = buildBaseSystemPrompt({ findingPolicy: "external" });
    expect(prompt).toContain("Thoroughness and persistence come before");
    expect(prompt).toContain("caller grades them after the run");
    expect(prompt).not.toContain("document_vulnerability");
    expect(prompt).not.toContain("published PoCs");
  });

  it.each([
    [session.rootPath, undefined],
    ["/project", undefined],
    ["/project", "/tmp/apex-external-prompt/helpers"],
  ])("uses the caller's finding contract for cwd %s", (cwd, fileWorkspaceRoot) => {
    const prompt = buildSessionWorkspaceSection(
      session,
      cwd,
      ["execute_command", "read_file"],
      fileWorkspaceRoot,
      "external",
    );
    expect(prompt).toContain("caller's output contract");
    expect(prompt).not.toContain("document_vulnerability");
  });

  it("keeps source guidance policy-safe even when tool names are not supplied", () => {
    const prompt = buildSessionWorkspaceSection(
      { ...session, config: { codebasePath: "/project" } },
      "/project",
      undefined,
      undefined,
      "external",
    );
    expect(prompt).toContain("Source Code Assessment");
    expect(prompt).not.toContain("document_vulnerability");
  });
});

describe("sandboxed workspace prompt guidance", () => {
  const hostRoot = "/root/.pensar/executions/exec-123";
  const session = {
    rootPath: hostRoot,
    findingsPath: `${hostRoot}/findings`,
    pocsPath: `${hostRoot}/pocs`,
    scratchpadPath: `${hostRoot}/scratchpad`,
    logsPath: `${hostRoot}/logs`,
    config: { codebasePath: "/workspace/repo" },
  };

  it("never emits host session or scratchpad paths when sandboxed", () => {
    const withHelperRoot = buildSessionWorkspaceSection(
      session,
      "/workspace/repo",
      ["execute_command", "read_file", "profile_codebase"],
      "/workspace/repo/.pensar/subagents/sub_1/helpers",
      "native",
      { sandboxed: true },
    );
    expect(withHelperRoot).not.toContain(hostRoot);
    expect(withHelperRoot).toContain(
      "/workspace/repo/.pensar/subagents/sub_1/helpers",
    );

    const withProjectCwd = buildSessionWorkspaceSection(
      session,
      "/workspace/repo",
      ["execute_command", "read_file", "profile_codebase", "update_file"],
      undefined,
      "native",
      { sandboxed: true },
    );
    expect(withProjectCwd).not.toContain(hostRoot);
    expect(withProjectCwd).toContain(".pensar/scratchpad");

    const withReadOnlySource = buildSessionWorkspaceSection(
      session,
      "/workspace/repo",
      ["execute_command", "read_file", "profile_codebase"],
      undefined,
      "native",
      { sandboxed: true },
    );
    expect(withReadOnlySource).not.toContain(hostRoot);
    expect(withReadOnlySource).toContain(".pensar/scratchpad");

    const withExternalPolicy = buildSessionWorkspaceSection(
      session,
      "/workspace/repo",
      ["execute_command", "read_file"],
      undefined,
      "external",
      { sandboxed: true },
    );
    expect(withExternalPolicy).not.toContain(hostRoot);
    expect(withExternalPolicy).toContain(".pensar/scratchpad");
  });
});
