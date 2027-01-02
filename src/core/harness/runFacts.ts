import type { AgentEventBus, AgentEventMap } from "../eventBus";

export interface SpawnedWorker {
  subagentId: string;
  /** The tool whose call started it, once that call has returned. */
  spawnedBy?: string;
  failed: boolean;
}

export interface RunFacts {
  /**
   * Calls seen on the bus by tool name: the agent's own, and its children's where the host forwards them.
   * `failed` counts calls that threw or whose result says `success: false`.
   */
  toolCalls(): Record<string, { total: number; failed: number }>;
  /** The workers the agent started, grouped by the model step that started them, oldest first. */
  waves(): readonly (readonly SpawnedWorker[])[];
}

/** Counts a run's tool calls and groups the workers `agentId` started into waves, from its event bus. */
export function trackRunFacts(bus: AgentEventBus, agentId?: string): RunFacts {
  const tools = new Map<string, { total: number; failed: number }>();
  const toolOfCall = new Map<string, string>();
  const callOfWorker = new Map<string, string>();
  const failed = new Set<string>();
  const waves: string[][] = [];
  let open: string[] | undefined;
  const own = (id?: string) => !id || id === agentId;

  bus.on("tool-result", (event: AgentEventMap["tool-result"]) => {
    const result =
      typeof event.result === "object" && event.result !== null
        ? (event.result as Record<string, unknown>)
        : {};
    const threw = result.type === "error-text" || result.type === "error-json";
    const tally = tools.get(event.toolName) ?? { total: 0, failed: 0 };
    tally.total++;
    if (threw || result.success === false) tally.failed++;
    tools.set(event.toolName, tally);
    toolOfCall.set(event.toolCallId, event.toolName);
  });
  bus.on("subagent-spawn", (event: AgentEventMap["subagent-spawn"]) => {
    if (!own(event.parentSubagentId)) return;
    if (!open) {
      open = [];
      waves.push(open);
    }
    open.push(event.subagentId);
    if (event.parentToolCallId)
      callOfWorker.set(event.subagentId, event.parentToolCallId);
  });
  bus.on("subagent-complete", (event: AgentEventMap["subagent-complete"]) => {
    if (event.status === "failed") failed.add(event.subagentId);
    else failed.delete(event.subagentId);
  });
  bus.on("step-finish", (event: AgentEventMap["step-finish"]) => {
    if (own(event.subagentId)) open = undefined;
  });
  return {
    toolCalls: () => Object.fromEntries(tools),
    waves: () =>
      waves.map((wave) =>
        wave.map((subagentId) => ({
          subagentId,
          spawnedBy: toolOfCall.get(callOfWorker.get(subagentId) ?? ""),
          failed: failed.has(subagentId),
        })),
      ),
  };
}
