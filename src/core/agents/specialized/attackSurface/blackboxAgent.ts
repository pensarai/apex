import { AgentRuntime } from "../../../harness/agentRuntime";
import { nativeAgentDefinition } from "../../../harness/agentSpawn";
import type { AgentDefinition } from "../../../harness/defineAgent";
import {
  type AttackSurfaceAgentInput,
  type AttackSurfaceResult,
  blackboxAttackSurfaceConfig,
} from "../../blackbox-attack-surface/config";

export type { AttackSurfaceAgentInput, AttackSurfaceResult };

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// AttackSurfaceAgent
// ---------------------------------------------------------------------------

/**
 * A recon-focused specialisation of {@link OffensiveSecurityAgent}.
 *
 * Maps the entire attack surface of a target — discovers assets, endpoints,
 * authentication flows, and produces a list of targets for deep testing.
 *
 * `consume()` returns an {@link AttackSurfaceResult} with the full analysis.
 *
 * @example
 * ```ts
 * const agent = new AttackSurfaceAgent({
 *   target: "https://example.com",
 *   model: "claude-sonnet-4-20250514",
 *   session,
 * });
 *
 * const { targets, results } = await agent.consume({
 *   onTextDelta: (d) => process.stdout.write(d.text),
 *   onToolCall:  (d) => console.log(`→ ${d.toolName}`),
 * });
 *
 * console.log(`Identified ${targets.length} targets for deep testing`);
 * ```
 */
export class BlackboxAttackSurfaceAgent extends AgentRuntime<
  AttackSurfaceAgentInput,
  AttackSurfaceResult,
  unknown
> {
  constructor(opts: AttackSurfaceAgentInput) {
    super(
      nativeAgentDefinition(
        blackboxAttackSurfaceConfig,
        opts,
        "",
      ) as AgentDefinition<
        AttackSurfaceAgentInput,
        AttackSurfaceResult,
        unknown
      >,
      opts,
    );
  }
}
