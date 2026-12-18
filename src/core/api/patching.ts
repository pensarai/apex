import {
  legacyPatchingAgentConfig,
  patchingAgentConfig,
} from "../agents/patching-agent/config";
import type {
  PatchingAgentInput,
  PatchResult,
} from "../agents/patching-agent/types";
import { createAgentFromConfig } from "../harness/agentRunner";
import type { OffensiveSecurityAgent } from "../harness/offensiveSecurityAgent";

export type { PatchingAgentInput, PatchResult };

function attachDefaultPatchingStreamListeners(
  agent: OffensiveSecurityAgent<PatchResult>,
): void {
  agent.eventBus.on("text-delta", (e) => {
    process.stdout.write(e.text);
  });
  agent.eventBus.on("tool-call-complete", (e) => {
    console.log(`→ calling ${e.toolName}`);
  });
  agent.eventBus.on("tool-result", (e) => {
    console.log(`✓ ${e.toolName} completed`);
  });
  agent.eventBus.on("error", (e) => {
    console.error("Patching agent error:", e.error);
  });
}

/**
 * Run the patching agent to fix a security vulnerability in a codebase.
 *
 * The agent reads, searches, and modifies code, then verifies the fix via
 * lint, type-check, and tests. When a sandbox is provided in the input,
 * tools automatically route operations through it.
 *
 * When no `eventBus` is passed on the input, default stdout / console
 * listeners are attached to the agent's bus for local CLI use.
 *
 * @returns Structured patch result with file changes and PR metadata.
 */
export async function runPatchingAgent(
  input: PatchingAgentInput,
): Promise<PatchResult> {
  const agent = createAgentFromConfig<PatchResult>(
    input.session.config?.taskToolsVersion === 1
      ? patchingAgentConfig
      : legacyPatchingAgentConfig,
    input,
    input,
  );
  if (!input.eventBus) {
    attachDefaultPatchingStreamListeners(agent);
  }
  return agent.consume();
}
