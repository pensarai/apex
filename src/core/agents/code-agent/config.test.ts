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

  describe("refuses a response over the endpoint files its own calls wrote", () => {
    let appDir: string;
    beforeEach(() => {
      appDir = join(mkdtempSync(join(tmpdir(), "code-agent-")), "web");
      mkdirSync(appDir);
      writeFileSync(join(appDir, "app.json"), JSON.stringify({ name: "web" }));
    });
    afterEach(() => rmSync(join(appDir, ".."), { recursive: true }));

    const validate = (
      input: Record<string, unknown>,
      written: string[],
    ): Promise<string | undefined> =>
      Promise.resolve(
        codeAgentConfig.hooks?.validateResponse?.(
          { codebasePath: "/repo", ...input },
          { summary: "ok" },
          {
            toolCalls: () =>
              written.map((filepath) => ({
                toolCallId: filepath,
                toolName: "document_endpoint",
                success: true,
                filepath,
              })),
          } as never,
        ),
      );

    it("after its input round-trips through JSON, as a durable spawn sends it", async () => {
      const input = JSON.parse(
        JSON.stringify({ endpointArtifactsDir: appDir }),
      );
      const endpoint = join(appDir, "asset_a.json");
      writeFileSync(endpoint, JSON.stringify({ routePath: "/a", line: "1" }));
      expect(
        codeAgentConfig.hooks?.validatesResponse?.(input, {} as never),
      ).toBe(true);
      const feedback = await validate(input, [endpoint]);
      expect(feedback).toContain(endpoint);
      expect(feedback).toContain("`line`");
      expect(feedback).toContain("expected number");
      writeFileSync(endpoint, JSON.stringify({ routePath: "/a", line: 1 }));
      expect(await validate(input, [endpoint])).toBeUndefined();
    });

    it("so the API agent's invalid file does not refuse the Pages agent, and still refuses the API agent", async () => {
      const page = join(appDir, "asset_page.json");
      const api = join(appDir, "asset_api.json");
      writeFileSync(
        page,
        JSON.stringify({ routePath: "/home", method: "PAGE" }),
      );
      writeFileSync(api, JSON.stringify({ routePath: "/api", line: "1" }));
      const input = { endpointArtifactsDir: appDir };
      expect(await validate(input, [page])).toBeUndefined();
      const apiFeedback = await validate(input, [api]);
      expect(apiFeedback).toContain(api);
      expect(apiFeedback).not.toContain(page);
    });

    it("ignores files written outside its directory", async () => {
      const elsewhere = join(appDir, "..", "asset_other.json");
      writeFileSync(elsewhere, JSON.stringify({ routePath: 1 }));
      expect(
        await validate({ endpointArtifactsDir: appDir }, [elsewhere]),
      ).toBeUndefined();
    });
  });
});
