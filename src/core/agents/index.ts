import type { AnyAgentConfig } from "../registry/agentConfig";
import { authenticationAgentConfig } from "./authentication-agent/config";
import { benchmarkComparisonConfig } from "./benchmark-comparison/config";
import { blackboxAttackSurfaceConfig } from "./blackbox-attack-surface/config";
import { codeAgentConfig } from "./code-agent/config";
import { environmentAgentConfig } from "./environment-agent/config";
import { findingJudgeConfig } from "./finding-judge/config";
import { generalizedAttackSurfaceConfig } from "./generalized-attack-surface/config";
import { patchingAgentConfig } from "./patching-agent/config";
import { pentestLeadConfig } from "./pentest-lead/config";
import { pentestWorkerConfig } from "./pentest-worker/config";
import { reconWorkerConfig } from "./recon-worker/config";
import { siemTriageConfig } from "./siem-triage/config";
import { targetedPentestWorkerConfig } from "./targeted-pentest-worker/config";
import { vulnerabilityReproductionConfig } from "./vulnerability-reproduction/config";
import { whiteboxAttackSurfaceConfig } from "./whitebox-attack-surface/config";

// Declared by hand: agents reference each other, so deriving names from the
// configs would be a type cycle. The map below must match it exactly.
export const APEX_AGENT_NAMES = [
  "authentication-agent",
  "benchmark-comparison",
  "blackbox-attack-surface",
  "code-agent",
  "environment-agent",
  "finding-judge",
  "generalized-attack-surface",
  "patching-agent",
  "pentest-lead",
  "pentest-worker",
  "recon-worker",
  "siem-triage",
  "targeted-pentest-worker",
  "vulnerability-reproduction",
  "whitebox-attack-surface",
] as const;

export type ApexAgentName = (typeof APEX_AGENT_NAMES)[number];

export const APEX_AGENTS = {
  "authentication-agent": authenticationAgentConfig,
  "benchmark-comparison": benchmarkComparisonConfig,
  "blackbox-attack-surface": blackboxAttackSurfaceConfig,
  "code-agent": codeAgentConfig,
  "environment-agent": environmentAgentConfig,
  "finding-judge": findingJudgeConfig,
  "generalized-attack-surface": generalizedAttackSurfaceConfig,
  "patching-agent": patchingAgentConfig,
  "pentest-lead": pentestLeadConfig,
  "pentest-worker": pentestWorkerConfig,
  "recon-worker": reconWorkerConfig,
  "siem-triage": siemTriageConfig,
  "targeted-pentest-worker": targetedPentestWorkerConfig,
  "vulnerability-reproduction": vulnerabilityReproductionConfig,
  "whitebox-attack-surface": whiteboxAttackSurfaceConfig,
} satisfies Record<ApexAgentName, AnyAgentConfig>;
