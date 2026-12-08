import type { SpecializedAgentInput } from "../../../harness";
import { AgentRuntime } from "../../../harness/agentRuntime";
import { nativeAgentDefinition } from "../../../harness/agentSpawn";
import type { AgentDefinition } from "../../../harness/defineAgent";
import {
  type SiemTriageResult,
  siemTriageConfig,
} from "../../siem-triage/config";
import type { SiemTriageInput } from "../../siem-triage/task";

export {
  SiemTriageEvidenceSchema,
  SiemTriageIndicatorSchema,
  SiemTriageRemediationSchema,
  SiemTriageResponseSchema,
  SiemTriageResultSchema,
  SiemTriageSeveritySchema,
  SiemTriageVerdictSchema,
} from "../../siem-triage/config";
export type {
  SiemAlertEvidence,
  SiemLogEvent,
  SiemLogSearch,
  SiemLogSearchQuery,
  SiemLogSearchResult,
} from "../../siem-triage/task";
export {
  buildAwsInvestigationTool,
  buildSearchSiemLogsTool,
  buildSiemTriagePrompt,
  buildSiemTriageSystemPrompt,
  compactLogEvents,
  SEARCH_SIEM_LOGS_TOOL_NAME,
} from "../../siem-triage/task";
export type { SiemTriageResult };

export interface SiemTriageAgentInput
  extends SpecializedAgentInput,
    SiemTriageInput {}

export class SiemTriageAgent extends AgentRuntime<
  SiemTriageAgentInput,
  SiemTriageResult,
  unknown
> {
  constructor(opts: SiemTriageAgentInput) {
    super(
      nativeAgentDefinition(
        siemTriageConfig,
        opts,
        "",
      ) as unknown as AgentDefinition<
        SiemTriageAgentInput,
        SiemTriageResult,
        unknown
      >,
      opts,
    );
  }
}
