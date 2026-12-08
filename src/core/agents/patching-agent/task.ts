import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { AgentRunContext } from "../../registry/agentConfig";
import { buildPatchingPrompt } from "../specialized/patching/prompts";
import type { PatchingInput } from "../specialized/patching/types";

const AGENTS_MD_FILENAMES = [
  "AGENTS.md",
  "agents.md",
  "CLAUDE.md",
  "claude.md",
];
const MAX_AGENTS_MD_SIZE = 50_000;

/**
 * Try to read an AGENTS.md (or similar) file from the repository root.
 * Returns the file content or undefined if none is found.
 */
export function readAgentsMd(cwd: string): string | undefined {
  for (const name of AGENTS_MD_FILENAMES) {
    try {
      const content = readFileSync(join(cwd, name), "utf-8");
      if (content.length > MAX_AGENTS_MD_SIZE) {
        return `${content.slice(0, MAX_AGENTS_MD_SIZE)}\n\n(truncated)`;
      }
      return content;
    } catch {
      // file doesn't exist, try next
    }
  }
  return undefined;
}

/**
 * Resolve the project instructions for a patching run.
 *
 * Sandbox runs must not import host-side files: the agent reads the repo's own
 * instructions from the actual runtime via read_file instead.
 */
export function resolvePatchingAgentsMd(
  cwd: string,
  sandboxed: boolean,
): string | undefined {
  return sandboxed ? undefined : readAgentsMd(cwd);
}

// Sandbox runs read the repo's own AGENTS.md via read_file at runtime rather
// than inlining a host file (canary #1099).
export function patchingTask(
  input: PatchingInput,
  run: AgentRunContext | undefined,
): string {
  if (!run) throw new Error("patching-agent needs a run context");
  const sandboxed = Boolean(run.backends?.sandboxed || run.sandbox);
  return buildPatchingPrompt(
    input.vulnerability,
    input.cwd,
    resolvePatchingAgentsMd(input.cwd, sandboxed),
    { runtimeInstructions: sandboxed },
  );
}
