import type { SpecializedAgentInput } from "../../../harness";
import { AgentRuntime } from "../../../harness/agentRuntime";
import { nativeClassDefinition } from "../../../harness/agentSpawn";
import { reconWorkerConfig } from "../../recon-worker/config";

export interface ReconWorkerInput extends SpecializedAgentInput {
  /** The scoped goal this worker was spawned to pursue. */
  goal: string;
  /** Origin (domain / IP / URL) the goal concerns, when applicable. */
  target?: string;
  /** Cloned-repo path the goal concerns, when applicable. */
  codebasePath?: string;
  /** Tool names to exclude from the default recon-worker roster. */
  excludeTools?: string[];
}

/**
 * A reconnaissance worker: the same primitive toolset as the generalized
 * attack-surface orchestrator, pointed at a single scoped goal. It cannot
 * spawn further recon workers or finalize the run — those tools are
 * orchestrator-only — which bounds the fan-out to one level.
 */
export class ReconWorkerAgent extends AgentRuntime<
  ReconWorkerInput,
  string,
  unknown
> {
  constructor(opts: ReconWorkerInput) {
    super(nativeClassDefinition(reconWorkerConfig, opts), opts);
  }
}
