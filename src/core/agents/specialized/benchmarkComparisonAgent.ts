import type { SpecializedAgentInput } from "../../harness";
import { AgentRuntime } from "../../harness/agentRuntime";
import { nativeClassDefinition } from "../../harness/agentSpawn";
import {
  type BenchmarkComparisonConfigInput,
  benchmarkComparisonConfig,
} from "../benchmark-comparison/config";
import type { ComparisonResult } from "./benchmark";

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export interface BenchmarkComparisonAgentInput extends SpecializedAgentInput {
  /** Path to the benchmark repo containing expected results */
  repoPath: string;
}

/** The typed result returned by `BenchmarkComparisonAgent.consume()`. */
export interface BenchmarkComparisonResult {
  /** The full comparison result with metrics */
  comparison: ComparisonResult | null;
  /** Path to the comparison results JSON */
  resultsPath: string;
}

// ---------------------------------------------------------------------------
// BenchmarkComparisonAgent
// ---------------------------------------------------------------------------

/**
 * A benchmark comparison specialisation of {@link OffensiveSecurityAgent}.
 *
 * Compares expected security findings from a benchmark against actual
 * findings from a pentest session. Uses a single tool
 * (`provide_comparison_results`) to output the comparison.
 *
 * `consume()` returns a {@link BenchmarkComparisonResult}.
 */
export class BenchmarkComparisonAgent extends AgentRuntime<
  BenchmarkComparisonAgentInput,
  BenchmarkComparisonResult,
  unknown
> {
  constructor(opts: BenchmarkComparisonAgentInput) {
    super(
      nativeClassDefinition<
        BenchmarkComparisonAgentInput,
        BenchmarkComparisonConfigInput,
        BenchmarkComparisonResult
      >(benchmarkComparisonConfig, opts),
      opts,
    );
  }
}
