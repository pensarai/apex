// Stable external import path. External consumers depend on this barrel.
// Tracked for migration into the public API in #726 — do not delete or
// restructure until those consumers are moved off the deep import.

export type {
  AuthBarrier,
  AuthBarrierType,
  AuthCredentials,
} from "../../authentication-agent/types";
export { AUTH_BARRIER_TYPES } from "../../authentication-agent/types";
export type { AuthenticationAgentInput, AuthenticationResult } from "./agent";
export { AuthenticationAgent, runAuthenticationAgent } from "./agent";
