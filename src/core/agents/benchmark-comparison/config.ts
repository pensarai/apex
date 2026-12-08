import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { hasToolCall } from "ai";
import { z } from "zod";
import { type ApexNames, defineAgentConfig } from "../../registry/agentConfig";
import type { ComparisonResult } from "../specialized/benchmark";
import type { BenchmarkComparisonResult } from "../specialized/benchmarkComparisonAgent";
import {
  buildComparisonPrompt,
  COMPARISON_SYSTEM_PROMPT,
  loadActualFindings,
  loadExpectedResults,
} from "./task";

export interface BenchmarkComparisonConfigInput {
  /** Path to the benchmark repo containing expected results */
  repoPath: string;
}

export const benchmarkComparisonConfig = defineAgentConfig<
  ApexNames,
  BenchmarkComparisonConfigInput,
  never
>({
  name: "benchmark-comparison",
  description:
    "Compares a benchmark's expected findings with a session's actual findings and scores the match.",
  input: z.object({ repoPath: z.string() }),
  tools: ["provide_comparison_results"],
  skills: [],
  limits: { steps: 10000 },
  prompt: {
    build: (input, run) => {
      if (!run) throw new Error("benchmark-comparison needs its run context");
      return {
        system: COMPARISON_SYSTEM_PROMPT,
        task: buildComparisonPrompt(
          loadExpectedResults(input.repoPath),
          loadActualFindings(run.session.rootPath),
        ),
      };
    },
  },
  hooks: {
    stopWhen: () => hasToolCall("provide_comparison_results"),
    resolveResult: (_input, _answer, _stream, run) => {
      if (!run) throw new Error("benchmark-comparison needs its run context");
      const resultsPath = join(run.session.rootPath, "comparison-results.json");
      let comparison: ComparisonResult | null = null;
      if (existsSync(resultsPath)) {
        try {
          comparison = JSON.parse(
            readFileSync(resultsPath, "utf-8"),
          ) as ComparisonResult;
        } catch {
          // May not have been written
        }
      }
      return { comparison, resultsPath } satisfies BenchmarkComparisonResult;
    },
  },
});
