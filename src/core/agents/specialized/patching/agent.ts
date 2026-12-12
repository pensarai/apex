import { AgentRuntime } from "../../../harness/agentRuntime";
import { nativeAgentDefinition } from "../../../harness/agentSpawn";
import type { AgentDefinition } from "../../../harness/defineAgent";
import {
  PATCHING_TOOLS,
  patchingAgentConfig,
} from "../../patching-agent/config";
import type {
  PatchingAgentInput,
  PatchResult,
} from "../../patching-agent/types";

export {
  readAgentsMd,
  resolvePatchingAgentsMd,
} from "../../patching-agent/task";

/** The patching agent's tools, ending in the `response` tool. */
export const PATCHING_ACTIVE_TOOLS = [...PATCHING_TOOLS, "response"] as const;

/**
 * A security patching agent that analyzes vulnerabilities and applies fixes.
 *
 * Uses filesystem tools to read, search, and modify code directly, and
 * `execute_command` to run lint, type-check, and test suites for verification.
 *
 * When an optional `sandbox` is provided, tools like `execute_command`,
 * `create_file`, and `update_file` automatically route operations through
 * the sandbox instead of the local filesystem, and project instructions are
 * read from the runtime rather than the host.
 *
 * The repository (`cwd`) is the agent's working directory: commands start
 * there and relative file-tool paths resolve against it — not against the
 * session root.
 *
 * Returns a structured {@link PatchResult} with the list of changed files,
 * PR title, and PR description.
 *
 * @example
 * ```ts
 * const agent = new PatchingAgent({
 *   cwd: "/tmp/cloned-repo",
 *   vulnerability: { name: "SQL Injection", severity: "critical", description: "..." },
 *   model: "claude-sonnet-4-20250514",
 *   session,
 *   sandbox, // optional — tools route through sandbox when provided
 * });
 *
 * const result = await agent.consume({
 *   onTextDelta: (d) => process.stdout.write(d.text),
 * });
 * ```
 */
export class PatchingAgent extends AgentRuntime<
  PatchingAgentInput,
  PatchResult,
  unknown
> {
  constructor(opts: PatchingAgentInput) {
    super(
      nativeAgentDefinition(
        patchingAgentConfig,
        opts,
        "",
      ) as unknown as AgentDefinition<PatchingAgentInput, PatchResult, unknown>,
      opts,
    );
  }
}
