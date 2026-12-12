// What the old agents/specialized/attackSurface/blackboxAgent path exported, without the removed BlackboxAttackSurfaceAgent class.
export type {
  AttackSurfaceAgentInput,
  AttackSurfaceResult,
  BlackboxAttackSurfaceInput,
  BlackboxRun,
} from "./config";
export {
  BlackboxAttackSurfaceInputSchema,
  blackboxAttackSurfaceConfig,
} from "./config";
export { buildBlackboxPrompt } from "./task";
