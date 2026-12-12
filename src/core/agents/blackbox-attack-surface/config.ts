import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { hasToolCall } from "ai";
import { z } from "zod";
import type {
  AttackSurfaceAnalysisResults,
  PentestTarget,
} from "../../attack-surface/types";
import { loadAttackSurfaceResults } from "../../attack-surface/types";
import type { SpecializedAgentInput } from "../../harness";
import {
  type AgentRunContext,
  type ApexNames,
  defineAgentConfig,
} from "../../registry/agentConfig";
import { SYSTEM as ATTACK_SURFACE_SYSTEM_PROMPT } from "./prompts";
import { buildBlackboxPrompt } from "./task";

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

/** The typed result of a blackbox attack-surface run. */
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

const NAME = "blackbox-attack-surface";

/** At least one of `target` or `cwd` must be provided. */
export interface BlackboxAttackSurfaceInput {
  target?: string;
  cwd?: string;
}

export const BlackboxAttackSurfaceInputSchema = z
  .object({
    target: z
      .string()
      .optional()
      .describe("Domain, IP, URL, network range or org name to analyze"),
    cwd: z
      .string()
      .optional()
      .describe("Working directory for source-code based analysis"),
  })
  .refine((input) => input.target !== undefined || input.cwd !== undefined, {
    message: "Pass a target or a cwd",
  });

export interface BlackboxRun extends AgentRunContext {
  subagentFolder: string;
}

function requireRun(run: BlackboxRun | undefined): BlackboxRun {
  if (!run) throw new Error(`${NAME} needs a run context`);
  return run;
}

function resolveTarget(input: BlackboxAttackSurfaceInput): string {
  return input.target ?? (input.cwd as string);
}

export const blackboxAttackSurfaceConfig = defineAgentConfig<
  ApexNames,
  BlackboxAttackSurfaceInput,
  unknown,
  BlackboxRun
>({
  name: NAME,
  description:
    "Maps a target's apps and endpoints from the outside and writes an attack-surface report.",
  input: BlackboxAttackSurfaceInputSchema,
  prompt: {
    build: (input, run) => ({
      system: ATTACK_SURFACE_SYSTEM_PROMPT,
      task: buildBlackboxPrompt(resolveTarget(input), requireRun(run).session),
    }),
  },
  tools: [
    // Core recon tools
    "execute_command",
    "document_app",
    "document_endpoint",
    "create_attack_surface_report",
    // Browser automation for SPAs, JS-heavy apps, and auth flows
    "browser_navigate",
    "browser_snapshot",
    "browser_screenshot",
    "computer_use",
    "browser_click",
    "browser_fill",
    "browser_evaluate",
    "browser_console",
    "browser_get_cookies",
    // Email tools (filtered out by base class when no inboxes configured)
    "email_list_inboxes",
    "email_list_messages",
    "email_search_messages",
    "email_get_message",
    // Send email (filtered out by base class when no SMTP configured)
    "send_email",
    // Mobile OTP list (filtered out by base class when no Mobile OTP cred)
    "sms_list_messages",
    // Web search tools — research target technologies, find known vulnerabilities
    "web_search",
    "get_page",
  ],
  skills: [],
  connectors: "inherit",
  limits: { steps: 10_000 },
  hooks: {
    setup: (_input, run) => {
      const subagentFolder = join(
        run.session.rootPath,
        "subagents",
        "attack-surface-agent",
      );
      if (!existsSync(subagentFolder)) {
        mkdirSync(subagentFolder, { recursive: true });
      }
      return { ...run, subagentFolder };
    },
    target: (input) => resolveTarget(input),
    stopWhen: () => hasToolCall("create_attack_surface_report"),
    onStepFinish: (_input, run, next) => async (e) => {
      await next?.(e);
      const messages = e.response.messages;
      if (messages !== undefined) {
        writeFileSync(
          join(run.subagentFolder, "attack-surface-agent.log"),
          JSON.stringify(messages, null, 2),
        );
      }
    },
    resolveResult: (_input, _answer, _stream, run) => {
      const { session } = requireRun(run);
      const resultsPath = join(session.rootPath, "attack-surface-results.json");
      const assetsPath = join(session.rootPath, "assets");
      let results: AttackSurfaceAnalysisResults | null = null;
      let targets: PentestTarget[] = [];

      if (existsSync(resultsPath)) {
        try {
          results = loadAttackSurfaceResults(resultsPath);
          targets = results.targets || [];
        } catch {
          // Report may not have been written yet
        }
      }

      return {
        results,
        targets,
        resultsPath,
        assetsPath,
      } satisfies AttackSurfaceResult;
    },
  },
});
