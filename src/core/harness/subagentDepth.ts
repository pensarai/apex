import type { AnyAgentConfig } from "../registry/agentConfig";

/** How deep a run is below its root, and the deepest level that may still be reached. */
export interface SubagentDepth {
  depth: number;
  maxDepth: number;
}

/** A root may have children and grandchildren, as in Console's runtime; a config's `maxSubagentDepth` only lowers it. */
export const DEFAULT_MAX_SUBAGENT_DEPTH = 2;

/** The depth a run of `config` works at: inherited from its spawner, or a root's. */
export function subagentDepthFor(
  config: Pick<AnyAgentConfig, "limits">,
  inherited: SubagentDepth = { depth: 0, maxDepth: DEFAULT_MAX_SUBAGENT_DEPTH },
): SubagentDepth {
  const own = config.limits.maxSubagentDepth;
  return {
    depth: inherited.depth,
    maxDepth:
      own === undefined
        ? inherited.maxDepth
        : Math.min(inherited.maxDepth, own),
  };
}

/** Whether a run at this depth may start subagents. */
export function canSpawn(depth: SubagentDepth): boolean {
  return depth.depth < depth.maxDepth;
}

export class SubagentDepthError extends Error {}

/** The depth a child of this run starts at; refuses at the limit. */
export function childDepth(
  parent: SubagentDepth,
  requested: string,
): SubagentDepth {
  if (!canSpawn(parent))
    throw new SubagentDepthError(
      `Subagent depth limit ${parent.maxDepth} reached: this agent is at depth ${parent.depth} and cannot start ${requested}.`,
    );
  return { depth: parent.depth + 1, maxDepth: parent.maxDepth };
}
