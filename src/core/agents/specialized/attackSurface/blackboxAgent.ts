import type {
  AttackSurfaceAnalysisResults,
  PentestTarget,
} from "../../../attack-surface/types";
import type { SpecializedAgentInput } from "../../../harness";
import { AgentRuntime } from "../../../harness/agentRuntime";
import { nativeAgentDefinition } from "../../../harness/agentSpawn";
import type { AgentDefinition } from "../../../harness/defineAgent";
import { blackboxAttackSurfaceConfig } from "../../blackbox-attack-surface/config";

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/** At least one of `target` or `cwd` must be provided. */
export type AttackSurfaceAgentInput = SpecializedAgentInput &
  (
    | {
        /** The target to analyze (domain, IP, URL, network range, or org name) */
        target: string;
        cwd?: string;
      }
    | {
        target?: string;
        /** Working directory for source-code based analysis */
        cwd: string;
      }
  ) & {
    /**
     * Whitebox-only: when false, the workflow skips the `@pensar/surface`
     * deterministic-enumeration path and uses the legacy pages+apiEndpoints
     * discovery agents. Defaults to `true`. Has no effect on blackbox runs.
     */
    surfaceIntegrationEnabled?: boolean;
  };

/** The typed result returned by `AttackSurfaceAgent.consume()`. */
export interface AttackSurfaceResult {
  /** The full analysis results (targets, assets, key findings) */
  results: AttackSurfaceAnalysisResults | null;
  /** All targets identified for deep penetration testing */
  targets: PentestTarget[];
  /** Absolute path to the attack-surface-results.json file */
  resultsPath: string;
  /** Absolute path to the session's assets directory */
  assetsPath: string;
}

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
