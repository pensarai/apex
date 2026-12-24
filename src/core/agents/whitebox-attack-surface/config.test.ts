import assert from "node:assert/strict";
import { describe, expect, it } from "vitest";
import { nativeAgentDefinition } from "../../harness/agentSpawn";
import type { SpecializedAgentInput } from "../../harness/types";
import type { SessionInfo } from "../../session";
import { whiteboxAttackSurfaceConfig } from "./config";
import { WhiteboxSubmitValidationError } from "./task";

function definition() {
  const opts = {
    codebasePath: "/work/repo",
    model: "test-model",
    session: { id: "ses_1", rootPath: "/tmp/x", config: {} } as SessionInfo,
  } as SpecializedAgentInput & { codebasePath: string };
  const def = nativeAgentDefinition(whiteboxAttackSurfaceConfig, opts, "");
  return { def, opts, state: def.createState?.(opts) };
}

const result = {
  repoType: "monorepo",
  packageManager: "pnpm",
  apps: [],
  summary: {
    totalApps: 0,
    totalPages: 0,
    totalApiEndpoints: 0,
    totalPentestObjectives: 0,
  },
};

async function stopped(
  def: ReturnType<typeof definition>["def"],
  opts: SpecializedAgentInput,
  state: unknown,
) {
  assert(def.stopWhen);
  const stops = [def.stopWhen(opts, state as never)].flat();
  return (await Promise.all(stops.map((s) => s?.({ steps: [] })))).some(
    Boolean,
  );
}

const streamWith = (toolNames: string[]) =>
  ({
    steps: Promise.resolve([
      { toolCalls: toolNames.map((toolName) => ({ toolName })) },
    ]),
  }) as never;

describe("whitebox attack surface config", () => {
  it("adds submit_results after the registry tools and no response tool", () => {
    const { def, opts, state } = definition();
    assert(state);
    expect(def.activeTools(opts, state).at(-1)).toBe("submit_results");
    expect(def.activeTools(opts, state)).not.toContain("response");
    expect(def.responseSchema?.(opts, state)).toBeUndefined();
  });

  it("stops only once a submission validated, and returns it", async () => {
    const { def, opts, state } = definition();
    assert(state && def.extraTools && def.resolveResult);
    const tools = def.extraTools(opts, state);
    expect(await stopped(def, opts, state)).toBe(false);
    await tools?.submit_results?.execute?.(result as never, {} as never);
    expect(await stopped(def, opts, state)).toBe(true);
    expect(
      await def.resolveResult(opts, state, streamWith(["submit_results"])),
    ).toBe(result);
  });

  it("fails loud when submit_results was called but never validated", async () => {
    const { def, opts, state } = definition();
    assert(state && def.resolveResult);
    await expect(
      def.resolveResult(opts, state, streamWith(["submit_results"])),
    ).rejects.toBeInstanceOf(WhiteboxSubmitValidationError);
    await expect(
      def.resolveResult(opts, state, streamWith(["grep"])),
    ).resolves.toMatchObject({ repoType: "unknown", apps: [] });
  });
});
