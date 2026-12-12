import { AgentRuntime } from "../../../harness/agentRuntime";
import { nativeClassDefinition } from "../../../harness/agentSpawn";
import type { CodeAgentInput } from "../../code-agent/config";
import { codeAgentConfig } from "../../code-agent/config";

export type { CodeAgentInput } from "../../code-agent/config";

// ---------------------------------------------------------------------------
// CodeAgent
// ---------------------------------------------------------------------------

/**
 * A general-purpose coding subagent built on {@link OffensiveSecurityAgent}.
 *
 * Uses filesystem tools (`read_file`, `list_files`, `grep`) and
 * `execute_command` to navigate and analyze a codebase. Designed to be
 * spawned by a parent agent for a specific, well-defined task.
 *
 * @example
 * ```ts
 * const agent = new CodeAgent({
 *   codebasePath: "/app/target-project",
 *   objective: "Find all API endpoints that lack authentication middleware",
 *   model: "claude-sonnet-4-20250514",
 *   session,
 * });
 *
 * await agent.consume({
 *   onTextDelta: (d) => process.stdout.write(d.text),
 *   onToolCall:  (d) => console.log(`→ ${d.toolName}`),
 * });
 * ```
 */
export class CodeAgent<TResult = void> extends AgentRuntime<
  CodeAgentInput<TResult>,
  TResult,
  unknown
> {
  constructor(opts: CodeAgentInput<TResult>) {
    super(nativeClassDefinition(codeAgentConfig, opts), opts);
  }
}
