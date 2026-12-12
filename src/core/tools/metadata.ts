/**
 * What a call does outside the model.
 * - read: no side effect
 * - sandbox: changes only the run's own environment (scratch files, shell,
 *   browser) or probes the in-scope target
 * - write: records results or changes product data or an external system
 * - destructive: a write that loses data or cannot be undone
 * - input: asks the operator and waits for an answer
 */
export type ToolEffect = "read" | "sandbox" | "write" | "destructive" | "input";

/** Capabilities the host must supply for the tool to work. */
export type ToolNeed = "sandbox" | "browser" | "network";

export const APEX_TOOLSETS = [
  "browser",
  "desktop",
  "shell",
  "http",
  "files",
  "whitebox",
  "recon",
  "auth",
  "findings",
  "workspace",
  "orchestration",
  "callbacks",
  "reporting",
  "memory",
  "messaging",
  "web",
  "skills",
  "interaction",
  "observability",
  "planning",
  "sessions",
] as const;

export type ApexToolset = (typeof APEX_TOOLSETS)[number];

export interface ToolMetadata<TToolset extends string = string> {
  effect: ToolEffect;
  /** Input or output can carry credentials, tokens or secrets. */
  sensitive?: boolean;
  toolset: TToolset;
  needs?: readonly ToolNeed[];
}
