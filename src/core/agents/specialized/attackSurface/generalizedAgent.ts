import { AgentRuntime } from "../../../harness/agentRuntime";
import { nativeClassDefinition } from "../../../harness/agentSpawn";
import { generalizedAttackSurfaceConfig } from "../../generalized-attack-surface/config";
import type {
  GeneralizedAttackSurfaceAgentInput,
  GeneralizedAttackSurfaceResult,
} from "../../generalized-attack-surface/task";

export {
  type ClientArtifact,
  type GeneralizedAttackSurfaceAgentInput,
  type GeneralizedAttackSurfaceResult,
  MAX_RECON_CONTINUATIONS,
  runGeneralizedReconToReport,
} from "../../generalized-attack-surface/task";

export class GeneralizedAttackSurfaceAgent extends AgentRuntime<
  GeneralizedAttackSurfaceAgentInput,
  GeneralizedAttackSurfaceResult,
  unknown
> {
  constructor(opts: GeneralizedAttackSurfaceAgentInput) {
    super(nativeClassDefinition(generalizedAttackSurfaceConfig, opts), opts);
  }
}
