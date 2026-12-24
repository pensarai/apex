import { z } from "zod";
import { type ApexNames, defineAgentConfig } from "../../registry/agentConfig";
import {
  AWS_TOOL_NAME,
  buildAwsInvestigationTool,
  buildSearchSiemLogsTool,
  buildSiemTriagePrompt,
  buildSiemTriageSystemPrompt,
  SEARCH_SIEM_LOGS_TOOL_NAME,
  type SiemTriageInput,
} from "./task";

const MAX_STEPS = 40;

export const SiemTriageVerdictSchema = z.enum([
  "true-positive",
  "benign-true-positive",
  "false-positive",
  "inconclusive",
]);

export const SiemTriageSeveritySchema = z.enum([
  "critical",
  "high",
  "medium",
  "low",
  "info",
]);

export const SiemTriageIndicatorSchema = z.object({
  type: z.enum([
    "ip",
    "domain",
    "url",
    "user",
    "host",
    "hash",
    "process",
    "other",
  ]),
  value: z.string().min(1),
  assessment: z.enum(["malicious", "suspicious", "benign", "unknown"]),
  note: z.string().optional(),
});

export const SiemTriageEvidenceSchema = z.object({
  source: z.enum(["alert", "siem-logs", "workspace-context", "threat-intel"]),
  observation: z.string().min(1),
});

export const SiemTriageRemediationSchema = z.object({
  priority: z.enum(["immediate", "short-term", "long-term"]),
  action: z.string().min(1),
  rationale: z.string().min(1),
  whatBreaks: z
    .string()
    .describe(
      "Downstream impact, affected dependencies, evidence and uncertainty if this action is applied. Required for immediate actions.",
    )
    .optional(),
});

export const SiemTriageResultSchema = z.object({
  verdict: SiemTriageVerdictSchema,
  confidence: z.enum(["high", "medium", "low"]),
  severity: SiemTriageSeveritySchema,
  summary: z.string().min(1),
  analysis: z.string().min(1),
  attackTechniques: z
    .array(z.object({ id: z.string().min(1), name: z.string().min(1) }))
    .default([]),
  indicators: z.array(SiemTriageIndicatorSchema).default([]),
  evidence: z.array(SiemTriageEvidenceSchema).min(1),
  remediation: z.array(SiemTriageRemediationSchema).min(1),
  detectionTuning: z.string().optional(),
});

export const SiemTriageResponseSchema = SiemTriageResultSchema.superRefine(
  (result, ctx) => {
    for (const [index, step] of result.remediation.entries()) {
      if (step.priority === "immediate" && !step.whatBreaks?.trim()) {
        ctx.addIssue({
          code: "custom",
          path: ["remediation", index, "whatBreaks"],
          message:
            "Assess downstream impact and uncertainty for this immediate action.",
        });
      }
    }
  },
);

export type SiemTriageResult = z.infer<typeof SiemTriageResultSchema>;

// Named spawns pass JSON, so the in-process log search and AWS adapters stay outside it.
const SiemTriageInputSchema: z.ZodType<SiemTriageInput> = z.object({
  alert: z.object({
    provider: z.string(),
    title: z.string(),
    message: z.string().optional(),
    ruleName: z.string().optional(),
    severity: z.string().optional(),
    occurredAt: z.string().optional(),
    sourceUrl: z.string().optional(),
    tags: z.array(z.string()).optional(),
    attributes: z.record(z.string(), z.unknown()).optional(),
  }),
  context: z.string().optional(),
});

export const siemTriageConfig = defineAgentConfig<
  ApexNames,
  SiemTriageInput,
  SiemTriageResult
>({
  name: "siem-triage",
  description:
    "Triages one SIEM alert into a verdict, severity, evidence and remediation plan.",
  input: SiemTriageInputSchema,
  prompt: {
    build: (input) => ({
      system: buildSiemTriageSystemPrompt(
        Boolean(input.logSearch),
        Boolean(input.awsInvestigation),
      ),
      task: buildSiemTriagePrompt(input.alert, input.context),
    }),
  },
  tools: ["web_search"],
  skills: [],
  output: SiemTriageResultSchema,
  reportError: false,
  limits: { steps: MAX_STEPS },
  hooks: {
    validateResponse: (_input, result) =>
      SiemTriageResponseSchema.safeParse(result).success
        ? undefined
        : "Every immediate action needs a nonblank whatBreaks assessment. Use the full investigation in this conversation to assess downstream impact and uncertainty, then resubmit the response. Do not invent dependencies or change the runbook to avoid assessing it.",
    extraTools: (input) =>
      input.logSearch || input.awsInvestigation
        ? {
            tools: {
              ...(input.logSearch && {
                [SEARCH_SIEM_LOGS_TOOL_NAME]: buildSearchSiemLogsTool(
                  input.logSearch,
                ),
              }),
              ...(input.awsInvestigation && {
                [AWS_TOOL_NAME]: buildAwsInvestigationTool(
                  input.awsInvestigation,
                ),
              }),
            },
          }
        : undefined,
    subagentName: (input) => input.subagentName ?? "SIEM triage",
  },
});
