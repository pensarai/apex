import type { z } from "zod";
import type { SpecializedAgentInput } from "../../../harness";
import { AgentRuntime } from "../../../harness/agentRuntime";
import { nativeClassDefinition } from "../../../harness/agentSpawn";
import { codeAgentConfig } from "../../code-agent/config";

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export interface CodeAgentInput<TResult = void> extends SpecializedAgentInput {
  /** Root path of the codebase to work in (absolute path) */
  codebasePath: string;

  /** The specific objective for this agent to accomplish */
  objective: string;

  /**
   * Zod schema for structured output via the `response` tool.
   *
   * When provided, the agent gets a `response` tool that captures
   * validated structured data. `consume()` then returns `TResult`.
   */
  responseSchema?: z.ZodSchema;

  system?: string;

  /**
   * Tool names to exclude from the default CodeAgent toolset.
   * Useful for scoping agents to only the tools they need (e.g.
   * excluding `document_app` from endpoint-discovery agents).
   */
  excludeTools?: string[];
}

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
