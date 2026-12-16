/**
 * Session State Loader
 *
 * Loads and reconstructs session state from the sessions directory
 * for displaying completed or interrupted sessions in the TUI.
 *
 * Subagent I/O (save + load + filename conventions) lives in persistence.ts.
 * This file orchestrates the higher-level session state assembly.
 */

import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { createLogger } from "../logger/structured";
import { scopedLogger } from "../util/lazyLogger";

const log = scopedLogger(() => createLogger("session:loader"));

/**
 * Attack surface results format
 */
export interface AttackSurfaceResults {
  summary?: {
    totalAssets?: number;
    totalDomains?: number;
    analysisComplete?: boolean;
  };
  discoveredAssets?: string[];
  targets?: Array<{
    target: string;
    objective: string;
    rationale?: string;
  }>;
  keyFindings?: string[];
}

/**
 * Load attack surface results
 */
export function loadAttackSurfaceResults(
  rootPath: string,
): AttackSurfaceResults | null {
  const resultsPath = join(rootPath, "attack-surface-results.json");
  if (!existsSync(resultsPath)) {
    return null;
  }

  try {
    return JSON.parse(readFileSync(resultsPath, "utf-8"));
  } catch (e) {
    log.error(
      "Failed to load attack surface results",
      e instanceof Error ? e : undefined,
      { error: String(e) },
    );
    return null;
  }
}
