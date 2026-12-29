import { readFileSync } from "node:fs";

/**
 * Type definitions for Attack Surface Analysis results
 * These types match the simplified answer tool schema
 */

export interface AttackSurfaceAnalysisResults {
  summary: AttackSurfaceSummary;
  discoveredAssets: string[];
  targets: PentestTarget[];
  keyFindings: string[];
  /** review_topology issues the agent left open, each with its reason. */
  limitations?: { issue: string; reason: string }[];
}

export interface AttackSurfaceSummary {
  totalAssets: number;
  totalDomains: number;
  highValueTargets: number;
  analysisComplete: boolean;
}

export interface PentestTarget {
  target: string;
  objective: string;
  rationale: string;
  authenticationInfo?: {
    method: string;
    details: string;
    credentials?: string;
    cookies?: string;
    headers?: string;
  };
}

/**
 * Helper function to load attack surface results from a session
 */
export function loadAttackSurfaceResults(
  resultsPath: string,
): AttackSurfaceAnalysisResults {
  const data = readFileSync(resultsPath, "utf-8");
  return JSON.parse(data) as AttackSurfaceAnalysisResults;
}
