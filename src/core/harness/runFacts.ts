import type { AgentEventBus, AgentEventMap } from "../eventBus";

export interface SpawnedWorker {
  agent: string;
  subagentId: string;
  failed: boolean;
}

export interface RunFacts {
  /**
   * Calls seen on the bus by tool name: the agent's own, and its children's where the host forwards them.
   * `failed` counts calls that threw or whose result says `success: false`.
   */
  toolCalls(): Record<string, { total: number; failed: number }>;
  /** The agent's `spawn_agent` calls, grouped by the model step that made them, oldest first. */
  waves(): readonly (readonly SpawnedWorker[])[];
}

/** Counts a run's tool calls and groups the workers `agentId` spawned into waves, from its event bus. */
export function trackRunFacts(bus: AgentEventBus, agentId?: string): RunFacts {
  const tools = new Map<string, { total: number; failed: number }>();
  const waves: SpawnedWorker[][] = [];
  let open: SpawnedWorker[] | undefined;
  const own = (id?: string) => !id || id === agentId;

  const onResult = (event: AgentEventMap["tool-result"]) => {
    const result =
      typeof event.result === "object" && event.result !== null
        ? (event.result as Record<string, unknown>)
        : {};
    const threw = result.type === "error-text" || result.type === "error-json";
    const tally = tools.get(event.toolName) ?? { total: 0, failed: 0 };
    tally.total++;
    if (threw || result.success === false) tally.failed++;
    tools.set(event.toolName, tally);
    if (event.toolName !== "spawn_agent" || !own(event.subagentId)) return;
    if (!open) {
      open = [];
      waves.push(open);
    }
    open.push({
      agent: String(result.agent ?? ""),
      subagentId: String(result.subagentId ?? ""),
      failed: threw || result.success === false,
    });
  };
  const onStep = (event: AgentEventMap["step-finish"]) => {
    if (own(event.subagentId)) open = undefined;
  };
  bus.on("tool-result", onResult);
  bus.on("step-finish", onStep);
  return {
    toolCalls: () => Object.fromEntries(tools),
    waves: () => waves,
  };
}
