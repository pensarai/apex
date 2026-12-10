import {
  type SiemTriageResult,
  siemTriageConfig,
} from "../agents/siem-triage/config";
import type { SiemTriageAgentInput } from "../agents/siem-triage/task";
import { createAgentFromConfig } from "../harness/agentRunner";

export function runSiemTriageAgent(
  input: SiemTriageAgentInput,
): Promise<SiemTriageResult> {
  const agent = createAgentFromConfig<SiemTriageResult>(
    siemTriageConfig,
    input,
    input,
  );

  if (!input.eventBus) {
    agent.eventBus.on("text-delta", (event) =>
      process.stdout.write(event.text),
    );
    agent.eventBus.on("tool-call-complete", (event) =>
      console.log(`→ ${event.toolName}`),
    );
    agent.eventBus.on("error", (event) =>
      console.error("SIEM triage agent error:", event.error),
    );
  }

  return agent.consume();
}

export type { SiemTriageResult } from "../agents/siem-triage/config";
export {
  SiemTriageResultSchema,
  SiemTriageSeveritySchema,
  SiemTriageVerdictSchema,
} from "../agents/siem-triage/config";
export type {
  SiemAlertEvidence,
  SiemLogEvent,
  SiemLogSearch,
  SiemLogSearchQuery,
  SiemLogSearchResult,
  SiemTriageAgentInput,
} from "../agents/siem-triage/task";
