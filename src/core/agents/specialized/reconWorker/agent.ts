import { AgentRuntime } from "../../../harness/agentRuntime";
import { nativeClassDefinition } from "../../../harness/agentSpawn";
import type { ReconWorkerInput } from "../../recon-worker/config";
import { reconWorkerConfig } from "../../recon-worker/config";

export type { ReconWorkerInput } from "../../recon-worker/config";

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
