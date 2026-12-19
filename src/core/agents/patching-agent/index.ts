// What the old agents/specialized/patching path exported, without the removed PatchingAgent class.
export {
  LEGACY_PATCHING_TOOLS,
  legacyPatchingAgentConfig,
  PATCHING_ACTIVE_TOOLS,
  PATCHING_TOOLS,
  PatchingInputSchema,
  patchingAgentConfig,
} from "./config";
export {
  buildPatchingPrompt,
  buildSystemPrompt,
  PATCHING_SYSTEM_PROMPT,
  PROJECT_INSTRUCTIONS_TAG,
} from "./prompts";
export { readAgentsMd } from "./task";
export type {
  PatchingAgentInput,
  PatchResult,
  VulnerabilityDetails,
} from "./types";
export { PatchResultSchema } from "./types";
