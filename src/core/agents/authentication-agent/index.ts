// What the old agents/specialized/authenticationAgent path exported, without the removed AuthenticationAgent class.
export { runAuthenticationAgent } from "../../api/authentication";
export type {
  AuthenticationAgentInput,
  AuthenticationInput,
  AuthenticationResult,
} from "./task";
export { buildAuthPrompt, loadAuthResult } from "./task";
export type { AuthBarrier, AuthBarrierType, AuthCredentials } from "./types";
export { AUTH_BARRIER_TYPES } from "./types";
