import { existsSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { hasToolCall, stepCountIs } from "ai";
import {
  type ApexNames,
  defineAgentConfig,
  requireRun,
} from "../../registry/agentConfig";
import { writeClientArtifacts } from "../../tools/topologyRecords";
import type {
  GeneralizedAttackSurfaceAgentInput,
  GeneralizedAttackSurfaceResult,
} from "../specialized/attackSurface/generalizedAgent";
import {
  buildCredentialsBlock,
  buildGeneralizedAttackSurfacePrompt,
  GENERALIZED_ATTACK_SURFACE_SYSTEM_PROMPT,
} from "../specialized/attackSurface/generalizedPrompts";
import { GENERALIZED_ATTACK_SURFACE_TOOLS } from "../specialized/attackSurface/reconToolset";
import {
  type AttackSurfaceAnalysisResults,
  loadAttackSurfaceResults,
  type PentestTarget,
} from "../specialized/attackSurface/types";

/** What the config reads of {@link GeneralizedAttackSurfaceAgentInput}. */
export type GeneralizedConfigInput = Pick<
  GeneralizedAttackSurfaceAgentInput,
  "target" | "excludeTools" | "continuation" | "clientArtifacts" | "updateBrief"
>;

export const generalizedAttackSurfaceConfig = defineAgentConfig<
  ApexNames,
  GeneralizedConfigInput,
  GeneralizedAttackSurfaceResult
>({
  name: "generalized-attack-surface",
  description:
    "Builds an application-level threat model and pentest objectives from an origin and its repositories.",
  tools: GENERALIZED_ATTACK_SURFACE_TOOLS,
  skills: [],
  connectors: "inherit",
  limits: {},
  prompt: {
    build: (input, run) => {
      const { session, credentialsText } = requireRun(run);
      return {
        system: GENERALIZED_ATTACK_SURFACE_SYSTEM_PROMPT,
        task: buildGeneralizedAttackSurfacePrompt(
          [...new Set([input.target, ...session.targets])],
          session.config?.connectedRepositories ?? [],
          session.config?.prompt,
          input.continuation,
          input.updateBrief,
          buildCredentialsBlock(
            credentialsText,
            session.config?.authenticationInstructions,
          ),
          input.clientArtifacts,
        ),
      };
    },
  },
  hooks: {
    setup: (input, run) => {
      const subagentFolder = join(
        run.session.rootPath,
        "subagents",
        "generalized-attack-surface",
      );
      if (!existsSync(subagentFolder)) {
        mkdirSync(subagentFolder, { recursive: true });
      }
      writeClientArtifacts(
        run.session.rootPath,
        (input.clientArtifacts ?? []).map(({ id, name, platform }) => ({
          id,
          name,
          platform,
        })),
      );
      return run;
    },
    target: (input) => input.target,
    activeTools: (input, tools) => {
      if (!input.excludeTools?.length) return tools;
      const excluded = new Set(input.excludeTools);
      return tools.filter((tool) => !excluded.has(tool));
    },
    stopWhen: () => [
      hasToolCall("create_attack_surface_report"),
      stepCountIs(10_000),
    ],
    resolveResult: (_input, _answer, _stream, run) => {
      const root = requireRun(run).session.rootPath;
      const resultsPath = join(root, "attack-surface-results.json");
      const assetsPath = join(root, "assets");
      let results: AttackSurfaceAnalysisResults | null = null;
      let targets: PentestTarget[] = [];
      if (existsSync(resultsPath)) {
        try {
          results = loadAttackSurfaceResults(resultsPath);
          targets = results.targets || [];
        } catch {
          // Report may not have been written yet.
        }
      }
      return { results, targets, resultsPath, assetsPath };
    },
  },
});
