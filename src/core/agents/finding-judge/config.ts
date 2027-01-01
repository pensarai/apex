import { z } from "zod";
import {
  settlingEvidence,
  type VerifierToolRecord,
  verifierToolRecords,
} from "../../findings/verification";
import {
  type AgentRunContext,
  type ApexNames,
  defineAgentConfig,
} from "../../registry/agentConfig";
import type { SessionInfo } from "../../session";
import { pentestBrowserEngine } from "../pentest-worker/config";
import {
  groundJudgeDecision,
  type JudgeAnswer,
  normalizeJudgeResult,
} from "./decision";
import { buildFindingJudgePrompt, findingJudgeSystemPrompt } from "./prompts";
import {
  type FindingJudgeAgentOutput,
  type FindingJudgeInput,
  FindingJudgeOutputSchema,
} from "./types";

export interface FindingJudgeConfigInput {
  finding: FindingJudgeInput;
  target?: string;
}

export interface FindingJudgeRun extends AgentRunContext {
  /** Every tool call this judge made, in order, for grounding its decision. */
  toolRecords: VerifierToolRecord[];
  /** Ungrounded answers sent back for a re-quote; capped so a judge that can't quote ends inconclusive. */
  groundingRejections: number;
  /** Steps finished so far, so a re-quote is only asked for while a step remains to answer it. */
  stepsTaken: number;
}

const MAX_GROUNDING_REJECTIONS = 1;
const JUDGE_STEP_LIMIT = 60;

function requireRun(run: FindingJudgeRun | undefined): FindingJudgeRun {
  if (!run) throw new Error("finding-judge needs its run context");
  return run;
}

export function validateJudgeAnswer(answer: JudgeAnswer): string | undefined {
  if (answer.decision === "inconclusive") {
    if (answer.unavailableReason === "none")
      return "Set unavailableReason to why verification could not settle the claim.";
    if (answer.valid)
      return "valid must be false when decision is inconclusive.";
    return undefined;
  }
  if (answer.unavailableReason !== "none")
    return "Set unavailableReason to 'none' unless decision is inconclusive.";
  if (!answer.observation?.trim())
    return `Quote in observation the exact tool output behind the ${answer.decision} decision, or set decision to inconclusive.`;
  if (answer.valid && answer.decision !== "confirmed")
    return "valid can be true only when decision is confirmed.";
  if (!answer.evidenceIds?.length)
    return `Cite in evidenceIds the toolCallId of each tool call whose output contains the observation, or set decision to inconclusive.`;
  return undefined;
}

/** Rejects a settling answer whose observation no cited call returned, so the judge can re-quote before it is downgraded. */
export function validateGroundedAnswer(
  answer: JudgeAnswer,
  records: readonly VerifierToolRecord[],
  submittedArtifacts: readonly string[],
  pocPath?: string,
  session?: SessionInfo,
): string | undefined {
  const invalid = validateJudgeAnswer(answer);
  if (
    invalid ||
    (answer.decision !== "confirmed" && answer.decision !== "contradicted")
  )
    return invalid;
  const settledBy = settlingEvidence(
    answer.decision,
    answer.observation ?? "",
    answer.evidenceIds ?? [],
    records,
    submittedArtifacts,
    pocPath,
    session,
  );
  if (settledBy.length > 0) return undefined;
  return "None of the calls in evidenceIds returned your observation verbatim. Copy observation exactly from one cited call's output: one contiguous excerpt of at least one full line, not a summary and not fragments joined from different lines or calls. Cite that call, or set decision to inconclusive.";
}

function submittedArtifacts(finding: FindingJudgeInput): string[] {
  return [
    finding.pocScript,
    finding.pocOutput.stdout,
    finding.pocOutput.stderr,
    finding.claim.evidence,
  ];
}

const FindingJudgeConfigInputSchema = z.object({
  finding: z.object({
    pocScript: z.string(),
    pocType: z.enum(["bash", "python", "javascript"]),
    pocPath: z.string().optional(),
    target: z.string().optional(),
    pocEnvironment: z.array(z.string()).optional(),
    pocCookieOrigin: z.string().optional(),
    pocOutput: z.object({
      stdout: z.string(),
      stderr: z.string(),
      exitCode: z.number(),
    }),
    claim: z.object({
      title: z.string(),
      description: z.string(),
      impact: z.string(),
      evidence: z.string(),
      endpoint: z.string(),
      vulnerabilityClass: z.string().optional(),
    }),
  }),
  target: z.string().optional(),
});

const JUDGE_EMAIL_SMS_READ_TOOLS = [
  "email_list_inboxes",
  "email_list_messages",
  "email_search_messages",
  "email_get_message",
  "sms_list_messages",
] as const;

export const findingJudgeConfig = defineAgentConfig<
  ApexNames,
  FindingJudgeConfigInput,
  FindingJudgeAgentOutput,
  FindingJudgeRun
>({
  name: "finding-judge",
  description:
    "Independently re-checks a claimed vulnerability and its proof of concept before it is filed.",
  input: FindingJudgeConfigInputSchema,
  tools: [
    "execute_command",
    "command_job",
    "http_request",
    "browser_navigate",
    "browser_snapshot",
    "browser_screenshot",
    "browser_click",
    "browser_fill",
    "browser_evaluate",
    "browser_get_cookies",
    "computer_use",
    "read_file",
    "list_files",
    "grep",
    "web_search",
    "get_page",
    ...JUDGE_EMAIL_SMS_READ_TOOLS,
  ],
  skills: [],
  connectors: "none",
  output: FindingJudgeOutputSchema,
  reportError: false,
  citesToolCalls: true,
  limits: { steps: JUDGE_STEP_LIMIT, timeMinutes: 20, onDeadline: "wrap-up" },
  prompt: {
    build: (input, run) => {
      if (!run) throw new Error("finding-judge needs its run context");
      return {
        system: findingJudgeSystemPrompt(run.callbackDomains),
        task: buildFindingJudgePrompt(
          {
            ...input.finding,
            target:
              input.finding.target ?? input.target ?? run.session.targets[0],
          },
          {
            credentialsText: run.credentialsText,
            availableEnvironmentVariables: run.environmentVariableNames,
          },
        ),
      };
    },
  },
  hooks: {
    setup: (_input, run) => ({
      ...run,
      toolRecords: [],
      groundingRejections: 0,
      stepsTaken: 0,
    }),
    onStepFinish: (_input, run, next) => async (step) => {
      run.stepsTaken += 1;
      run.toolRecords.push(...verifierToolRecords(step));
      await next?.(step);
    },
    validateResponse: (input, answer, run) => {
      const judgeRun = requireRun(run);
      const feedback = validateGroundedAnswer(
        answer,
        judgeRun.toolRecords,
        submittedArtifacts(input.finding),
        input.finding.pocPath,
        judgeRun.session,
      );
      if (!feedback || validateJudgeAnswer(answer)) return feedback;
      if (
        judgeRun.groundingRejections >= MAX_GROUNDING_REJECTIONS ||
        judgeRun.stepsTaken + 1 >= JUDGE_STEP_LIMIT
      )
        return undefined;
      judgeRun.groundingRejections += 1;
      return feedback;
    },
    resolveResult: (input, answer, _stream, run) =>
      answer &&
      groundJudgeDecision(
        normalizeJudgeResult(answer),
        requireRun(run).toolRecords,
        submittedArtifacts(input.finding),
        input.finding.pocPath,
        requireRun(run).session,
      ),
    target: (input, run) =>
      input.finding.target ?? input.target ?? run?.session.targets[0],
    browserEngine: (_input, run) => pentestBrowserEngine(run),
    subagentId: (_input, run) => run.subagentId ?? "finding-judge",
    subagentName: (_input, run) => run.subagentName ?? "Finding Judge",
  },
});
