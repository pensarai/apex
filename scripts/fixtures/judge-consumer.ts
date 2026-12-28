import type { BackgroundJobState } from "../../src/core/eventBus";
import type { FindingJudgeResult } from "../../src/core/findings/judge";

const legacyVerdictLabels: Record<
  NonNullable<BackgroundJobState["verdict"]>,
  string
> = {
  accepted: "Accepted",
  rejected: "Rejected",
  duplicate: "Duplicate",
};

function legacyConsumer(result: FindingJudgeResult, job: BackgroundJobState) {
  const valid: boolean = result.valid;
  return { valid, label: job.verdict && legacyVerdictLabels[job.verdict] };
}

void legacyConsumer;
