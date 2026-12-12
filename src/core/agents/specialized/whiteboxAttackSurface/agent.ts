import type { SpecializedAgentInput } from "../../../harness";
import { AgentRuntime } from "../../../harness/agentRuntime";
import { nativeAgentDefinition } from "../../../harness/agentSpawn";
import type { AgentDefinition } from "../../../harness/defineAgent";
import { whiteboxAttackSurfaceConfig } from "../../whitebox-attack-surface/config";
import type { WhiteboxAttackSurfaceResult } from "../../whitebox-attack-surface/types";

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export interface WhiteboxAttackSurfaceAgentInput extends SpecializedAgentInput {
  /** Root path of the codebase to analyze */
  codebasePath: string;
  /** Known domains associated with the project — agents can map discovered apps to these. */
  domains?: string[];
}

// ---------------------------------------------------------------------------
// WhiteboxAttackSurfaceAgent
// ---------------------------------------------------------------------------

/**
 * Orchestrator agent that maps the full attack surface of a codebase
 * by analyzing source code directly.
 *
 * Uses `spawn_coding_agent` to fan out app-level analysis, then
 * collects results via a structured `submit_results` tool injected
 * through `extraTools`.
 *
 * `consume()` returns a {@link WhiteboxAttackSurfaceResult} with all
 * discovered apps, endpoints, and pentest objectives.
 *
 * @example
 * ```ts
 * const agent = new WhiteboxAttackSurfaceAgent({
 *   codebasePath: "/app/target-project",
 *   model: "claude-sonnet-4-20250514",
 *   session,
 * });
 *
 * const result = await agent.consume({
 *   onTextDelta: (d) => process.stdout.write(d.text),
 *   onToolCall:  (d) => console.log(`→ ${d.toolName}`),
 * });
 *
 * console.log(`Found ${result.summary.totalApiEndpoints} API endpoints`);
 * ```
 */
export class WhiteboxAttackSurfaceAgent extends AgentRuntime<
  WhiteboxAttackSurfaceAgentInput,
  WhiteboxAttackSurfaceResult,
  unknown
> {
  constructor(opts: WhiteboxAttackSurfaceAgentInput) {
    super(
      nativeAgentDefinition(
        whiteboxAttackSurfaceConfig,
        opts,
        "",
      ) as AgentDefinition<
        WhiteboxAttackSurfaceAgentInput,
        WhiteboxAttackSurfaceResult,
        unknown
      >,
      opts,
    );
  }
}
