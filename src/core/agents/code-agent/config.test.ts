import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const { superInputs } = vi.hoisted(() => ({
  superInputs: [] as Array<Record<string, unknown>>,
}));

// Capture the input the code agent hands to the harness constructor so the
// read-focused tool wiring is asserted without standing up a real agent.
vi.mock("../../harness", () => ({
  OffensiveSecurityAgent: class {
    constructor(input: Record<string, unknown>) {
      superInputs.push(input);
    }
  },
}));

import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createAgentFromConfig } from "../../harness/agentRunner";
import { codeAgentConfig } from "./config";

function makeAgent(overrides: Record<string, unknown> = {}) {
  const input = {
    codebasePath: "/tmp/target-project",
    objective: "find missing auth middleware",
    model: "claude-sonnet-4-20250514" as never,
    session: { rootPath: "/tmp/apex-session" } as never,
    ...overrides,
  };
  createAgentFromConfig(codeAgentConfig, input, input);
  return superInputs[superInputs.length - 1] as {
    activeTools: string[];
    fileWorkspaceRoot?: string;
    system?: string;
  };
}

describe("code-agent stays a read-focused analysis agent", () => {
  beforeEach(() => {
    superInputs.length = 0;
  });

  it("wires the analysis toolset: read, list, grep, execute, whitebox, workspace doc", () => {
    const { activeTools } = makeAgent();
    for (const tool of [
      "read_file",
      "list_files",
      "grep",
      "execute_command",
      "run_code_query",
      "create_whitebox_candidate",
      "document_app",
      "document_endpoint",
    ]) {
      expect(activeTools).toContain(tool);
    }
  });

  it("wires no file-mutation, pentest-mutation, or orchestration tools", () => {
    const { activeTools } = makeAgent();
    for (const tool of [
      "create_file",
      "update_file",
      "delete_file",
      "apply_patch",
      "document_vulnerability",
      "spawn_pentest_agent",
      "spawn_coding_agent",
    ]) {
      expect(activeTools).not.toContain(tool);
    }
  });

  it("does not claim a helper file workspace — analysis only", () => {
    const input = makeAgent();
    expect(input.fileWorkspaceRoot).toBeUndefined();
  });

  it("honors excludeTools and adds the response tool only with a schema", () => {
    const input = makeAgent({
      excludeTools: ["document_app", "document_endpoint"],
      responseSchema: {
        safeParse: () => ({ success: true, data: undefined }),
      } as never,
    });
    expect(input.activeTools).not.toContain("document_app");
    expect(input.activeTools).not.toContain("document_endpoint");
    expect(input.activeTools).toContain("response");
    expect(input.activeTools).toContain("read_file");
  });

  it("recovers a structured run that ends without submitting its response", () => {
    const input = makeAgent({
      responseSchema: {
        safeParse: () => ({ success: true, data: undefined }),
      } as never,
    }) as { recoverIncompleteResponse?: boolean };
    expect(input.recoverIncompleteResponse).toBe(true);
  });

  it("refuses its response through the validator the caller supplies, and accepts every answer without one", async () => {
    const schema = {
      safeParse: () => ({ success: true, data: undefined }),
    } as never;
    const validateResponse = vi.fn(async () => "Fix artifact.json");
    const validated = makeAgent({
      responseSchema: schema,
      validateResponse,
    }) as { validateResponse?: (answer: unknown) => unknown };
    await expect(validated.validateResponse?.({ done: true })).resolves.toBe(
      "Fix artifact.json",
    );
    expect(validateResponse).toHaveBeenCalledWith({ done: true });
    const plain = makeAgent({ responseSchema: schema }) as {
      validateResponse?: (answer: unknown) => unknown;
    };
    expect(await plain.validateResponse?.({ done: true })).toBeUndefined();
  });

  it("does not tell an externally graded code child to use the native finding tool", () => {
    const input = makeAgent({ findingPolicy: "external" });
    expect(input.system).toContain("Work sink-first");
    expect(input.system).not.toContain("document_vulnerability");
  });

  describe("refuses a response over the endpoint artifacts its own calls wrote", () => {
    let rootPath: string;
    beforeEach(() => {
      rootPath = mkdtempSync(join(tmpdir(), "code-agent-"));
      mkdirSync(join(rootPath, "assets", "web"), { recursive: true });
    });
    afterEach(() => rmSync(rootPath, { recursive: true }));

    const write = (artifact: string, record: unknown) =>
      writeFileSync(join(rootPath, "assets", artifact), JSON.stringify(record));
    const validate = (
      input: Record<string, unknown>,
      written: string[],
      run: Record<string, unknown> = {},
    ): Promise<string | undefined> =>
      Promise.resolve(
        codeAgentConfig.hooks?.validateResponse?.(
          { codebasePath: "/repo", ...input },
          { summary: "ok" },
          {
            session: { rootPath },
            toolCalls: () =>
              written.map((artifact) => ({
                toolCallId: artifact,
                toolName: "document_endpoint",
                success: true,
                artifact,
              })),
            ...run,
          } as never,
        ),
      );

    it("after its input round-trips through JSON, as a durable spawn sends it", async () => {
      const input = JSON.parse(JSON.stringify({ endpointArtifactsApp: "Web" }));
      write("web/asset_a.json", { routePath: "/a", line: "1" });
      expect(
        codeAgentConfig.hooks?.validatesResponse?.(input, {} as never),
      ).toBe(true);
      const feedback = await validate(input, ["web/asset_a.json"]);
      expect(feedback).toContain("web/asset_a.json");
      expect(feedback).not.toContain(rootPath);
      expect(feedback).toContain("`line`");
      expect(feedback).toContain("expected number");
      expect(feedback).toContain("`document_endpoint` again");
      write("web/asset_a.json", { routePath: "/a", line: 1 });
      expect(await validate(input, ["web/asset_a.json"])).toBeUndefined();
    });

    it("so the API agent's invalid file does not refuse the Pages agent, and still refuses the API agent", async () => {
      write("web/asset_page.json", { routePath: "/home", method: "PAGE" });
      write("web/asset_api.json", { routePath: "/api", line: "1" });
      const input = { endpointArtifactsApp: "web" };
      expect(await validate(input, ["web/asset_page.json"])).toBeUndefined();
      const apiFeedback = await validate(input, ["web/asset_api.json"]);
      expect(apiFeedback).toContain("web/asset_api.json");
      expect(apiFeedback).not.toContain("asset_page");
    });

    it("ignores artifacts written for another app", async () => {
      mkdirSync(join(rootPath, "assets", "other"));
      write("other/asset_x.json", { routePath: 1 });
      expect(
        await validate({ endpointArtifactsApp: "web" }, ["other/asset_x.json"]),
      ).toBeUndefined();
    });

    it("reads the session's local assets when a sandboxed run has no artifacts root, as document_endpoint writes them", async () => {
      write("web/asset_a.json", { routePath: "/a", line: "1" });
      const readRaw = vi.fn();
      const feedback = await validate(
        { endpointArtifactsApp: "web" },
        ["web/asset_a.json"],
        { backends: { fs: { readRaw } } },
      );
      expect(readRaw).not.toHaveBeenCalled();
      expect(feedback).toContain("- web/asset_a.json: `line`");
      expect(feedback).not.toContain(rootPath);
    });

    it("reads a sandboxed run's artifacts through its fs backend under its artifacts root", async () => {
      const readRaw = vi.fn(async (path: string) => ({
        success: true,
        error: "",
        path,
        content: JSON.stringify({ routePath: "/a", line: "1" }),
      }));
      const feedback = await validate(
        { endpointArtifactsApp: "web" },
        ["web/asset_a.json"],
        {
          attackSurfaceArtifactsPath: "/sandbox/recon",
          backends: { fs: { readRaw } },
        },
      );
      expect(readRaw).toHaveBeenCalledWith("/sandbox/recon/web/asset_a.json");
      expect(feedback).toContain("- web/asset_a.json: `line`");
      expect(feedback).not.toContain("/sandbox/recon");
    });
  });
});
