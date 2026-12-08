import { z } from "zod";
import {
  type AnyAgentConfig,
  legacyAgentConfig,
} from "../registry/agentConfig";
import { blackboxAttackSurfaceDefinition } from "./specialized/attackSurface/blackboxAgent";
import { generalizedAttackSurfaceDefinition } from "./specialized/attackSurface/generalizedAgent";
import { authenticationAgentDefinition } from "./specialized/authenticationAgent/agent";
import { benchmarkComparisonDefinition } from "./specialized/benchmarkComparisonAgent";
import { codeAgentDefinition } from "./specialized/codeAgent/agent";
import { environmentAgentDefinition } from "./specialized/environment/agent";
import { findingJudgeDefinition } from "./specialized/findingJudge/agent";
import { patchingAgentDefinition } from "./specialized/patching/agent";
import { targetedPentestWorker } from "./specialized/pentest/agent";
import { reconWorkerDefinition } from "./specialized/reconWorker/agent";
import { siemTriageDefinition } from "./specialized/siemTriage/agent";
import { vulnerabilityReproductionDefinition } from "./specialized/vulnerabilityReproduction/agent";
import { whiteboxAttackSurfaceDefinition } from "./specialized/whiteboxAttackSurface/agent";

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
  "recon-worker",
  "siem-triage",
  "targeted-pentest-worker",
  "vulnerability-reproduction",
  "whitebox-attack-surface",
] as const;

export type ApexAgentName = (typeof APEX_AGENT_NAMES)[number];

export const APEX_AGENTS = {
  "authentication-agent": legacyAgentConfig(
    { definition: authenticationAgentDefinition },
    {
      description:
        "Logs in to a target through its real auth flow and exports the resulting cookies and headers.",
      connectors: "none",
    },
  ),
  "benchmark-comparison": legacyAgentConfig(
    { definition: benchmarkComparisonDefinition },
    {
      description:
        "Compares a benchmark's expected findings with a session's actual findings and scores the match.",
    },
  ),
  "blackbox-attack-surface": legacyAgentConfig(
    { definition: blackboxAttackSurfaceDefinition },
    {
      description:
        "Maps a target's apps and endpoints from the outside and writes an attack-surface report.",
      connectors: "inherit",
    },
  ),
  "code-agent": legacyAgentConfig(
    { factory: () => codeAgentDefinition() },
    {
      description:
        "Works one objective inside a codebase with read, search and whitebox analysis tools.",
      connectors: "none",
      input: z.object({
        codebasePath: z.string().describe("Root directory to work in"),
      }),
      toSpec: (task, input) => ({
        type: "code",
        codebasePath: input.codebasePath,
        objective: task,
      }),
    },
  ),
  "environment-agent": legacyAgentConfig(
    { definition: environmentAgentDefinition },
    {
      description:
        "Starts and validates a repository's development environment and reports how to reach it.",
    },
  ),
  "finding-judge": legacyAgentConfig(
    { definition: findingJudgeDefinition },
    {
      description:
        "Independently re-checks a claimed vulnerability and its proof of concept before it is filed.",
      connectors: "none",
    },
  ),
  "generalized-attack-surface": legacyAgentConfig(
    { definition: generalizedAttackSurfaceDefinition },
    {
      description:
        "Builds an application-level threat model and pentest objectives from an origin and its repositories.",
    },
  ),
  "patching-agent": legacyAgentConfig(
    { definition: patchingAgentDefinition },
    {
      description:
        "Writes and verifies a code patch for a reported vulnerability in a cloned repository.",
    },
  ),
  "recon-worker": legacyAgentConfig(
    { factory: reconWorkerDefinition },
    {
      description:
        "Pursues one scoped reconnaissance goal for the attack-surface orchestrator.",
      connectors: "inherit",
      input: z.object({
        target: z.string().optional().describe("Origin the goal concerns"),
        codebasePath: z
          .string()
          .optional()
          .describe("Cloned-repo path the goal concerns"),
      }),
      toSpec: (task, input) => ({
        type: "recon-worker",
        goal: task,
        target: input.target,
        codebasePath: input.codebasePath,
      }),
    },
  ),
  "siem-triage": legacyAgentConfig(
    { definition: siemTriageDefinition },
    {
      description:
        "Triages one SIEM alert into a verdict, severity, evidence and remediation plan.",
    },
  ),
  "targeted-pentest-worker": legacyAgentConfig(
    { definition: targetedPentestWorker },
    {
      description:
        "Tests a target against a list of objectives, as the lead that delegates or as a worker.",
      connectors: "inherit",
      input: z.object({
        target: z.string().describe("Full URL of the endpoint to test"),
        context: z
          .string()
          .optional()
          .describe("Grounding context, treated as guidance"),
      }),
      toSpec: (task, input) => ({
        type: "pentest",
        target: input.target,
        objectives: [task],
        context: input.context,
        role: "worker",
      }),
    },
  ),
  "vulnerability-reproduction": legacyAgentConfig(
    { definition: vulnerabilityReproductionDefinition },
    {
      description:
        "Reproduces or disproves a submitted vulnerability report against an authorized target.",
    },
  ),
  "whitebox-attack-surface": legacyAgentConfig(
    { definition: whiteboxAttackSurfaceDefinition },
    {
      description:
        "Maps the apps, endpoints and cloud resources defined in a codebase.",
      connectors: "inherit",
    },
  ),
} satisfies Record<ApexAgentName, AnyAgentConfig>;
