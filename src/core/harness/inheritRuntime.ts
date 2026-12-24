import type { SpawnRuntime } from "./subagentSpawner";

/** Fields every spawned child inherits from its parent, at every spawn site. */
export type InheritedRuntimeKey =
  | "backends"
  | "display"
  | "languageModelMiddleware"
  | "toolProtocol"
  | "usageRecorder"
  | "toolExecutionContext"
  | "streamIdFactory"
  | "connectorTools"
  | "skillsRegistry";

/** Every key present (values may be `undefined`), so a key added above without a line below fails `tsc`. */
export type InheritedRuntime = {
  [K in InheritedRuntimeKey]: SpawnRuntime[K];
};

/**
 * The one place a parent's harness is copied into a child's: spawn tools build
 * `SpawnRuntime` with it, and the spawner's child runners build each agent's
 * input with it, so a new field reaches every child type at once.
 */
export function inheritRuntime(
  source: Partial<InheritedRuntime>,
): InheritedRuntime {
  return {
    backends: source.backends,
    display: source.display,
    languageModelMiddleware: source.languageModelMiddleware,
    toolProtocol: source.toolProtocol,
    usageRecorder: source.usageRecorder,
    toolExecutionContext: source.toolExecutionContext,
    streamIdFactory: source.streamIdFactory,
    connectorTools: source.connectorTools,
    skillsRegistry: source.skillsRegistry,
  };
}
