import type { AgentEventBus, AgentEventMap } from "../eventBus";

const DOCUMENT_TOOL = "document_vulnerability";

/** The finding ids an agent documented, as its event bus reported them. */
export interface DocumentedFindings {
  /** Finding file names without extension, in the order they were saved. */
  readonly ids: readonly string[];
  /** Stops listening; `ids` stays readable. */
  dispose(): void;
}

/** The id of the finding a `document_vulnerability` result saved, if it saved one. */
export function documentedFindingId(result: unknown): string | undefined {
  if (typeof result !== "object" || result === null) return undefined;
  const { success, filepath } = result as {
    success?: unknown;
    filepath?: unknown;
  };
  if (success !== true || typeof filepath !== "string") return undefined;
  const name = filepath.split(/[\\/]/).pop() ?? "";
  return name.replace(/\.(md|json)$/, "") || undefined;
}

/**
 * Records the findings one agent documents, from successful
 * `document_vulnerability` results on its bus. Direct and code-mode calls
 * both emit `tool-result`; results from the agent's own children are skipped
 * when `subagentId` is given.
 * @public Consumed by Console's durable subagent runtime.
 */
export function trackDocumentedFindings(
  bus: AgentEventBus,
  subagentId?: string,
): DocumentedFindings {
  const ids: string[] = [];
  const onResult = (event: AgentEventMap["tool-result"]) => {
    if (event.toolName !== DOCUMENT_TOOL) return;
    if (subagentId && event.subagentId && event.subagentId !== subagentId) {
      return;
    }
    const id = documentedFindingId(event.result);
    if (id && !ids.includes(id)) ids.push(id);
  };
  bus.on("tool-result", onResult);
  return {
    ids,
    dispose: () => bus.off("tool-result", onResult),
  };
}

const SPAWN_TOOL = "spawn_agent";

/** A child an agent ran with `spawn_agent`, as the agent's bus reported it. */
export interface SpawnedAgentResult {
  subagentId: string;
  agent: string;
  /** The `spawn_agent` tool result the parent received. */
  result: Readonly<Record<string, unknown>>;
  /** The `input` the parent passed to `spawn_agent`: what the child was assigned. */
  input: unknown;
  /** Findings the child itself documented, from its own events. */
  findingIds: readonly string[];
  /** The endpoint each documented finding was filed at, when its call reported one. */
  findingEndpoints?: Readonly<Record<string, string>>;
}

export interface SpawnedAgents {
  list(): readonly SpawnedAgentResult[];
  /** Stops listening; `list` stays readable. */
  dispose(): void;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

/**
 * Records the children one agent ran by name and the findings each documented,
 * so a hook can check what the agent claims about them against what happened.
 * @public Consumed by Console's durable subagent runtime.
 */
export function trackSpawnedAgents(
  bus: AgentEventBus,
  subagentId?: string,
): SpawnedAgents {
  const spawned = new Map<
    string,
    { agent: string; result: Record<string, unknown>; input: unknown }
  >();
  const documented = new Map<string, string[]>();
  const endpoints = new Map<string, Record<string, string>>();
  const documentEndpoints = new Map<string, string>();
  const inputs = new Map<string, unknown>();
  const onCall = (event: AgentEventMap["tool-call-complete"]) => {
    const own = !event.subagentId || event.subagentId === subagentId;
    if (
      event.toolName === DOCUMENT_TOOL &&
      !own &&
      isRecord(event.args) &&
      typeof event.args.endpoint === "string"
    ) {
      documentEndpoints.set(event.toolCallId, event.args.endpoint);
      return;
    }
    if (event.toolName !== SPAWN_TOOL || !own || !isRecord(event.args)) return;
    inputs.set(event.toolCallId, event.args.input);
  };
  const onResult = (event: AgentEventMap["tool-result"]) => {
    const own = !event.subagentId || event.subagentId === subagentId;
    if (event.toolName === DOCUMENT_TOOL && !own && event.subagentId) {
      const id = documentedFindingId(event.result);
      if (!id) return;
      const ids = documented.get(event.subagentId) ?? [];
      if (!ids.includes(id)) ids.push(id);
      documented.set(event.subagentId, ids);
      const endpoint = documentEndpoints.get(event.toolCallId);
      if (endpoint) {
        endpoints.set(event.subagentId, {
          ...endpoints.get(event.subagentId),
          [id]: endpoint,
        });
      }
      return;
    }
    if (event.toolName !== SPAWN_TOOL || !own) return;
    record(event.result, inputs.get(event.toolCallId));
  };
  const record = (result: unknown, input: unknown) => {
    if (!isRecord(result)) return;
    const { subagentId: childId, agent } = result;
    if (typeof childId !== "string" || !childId || typeof agent !== "string") {
      return;
    }
    spawned.set(childId, { agent, result, input });
  };
  // A background child's completion carries the payload a blocking spawn_agent returns.
  const onDelivered = (event: AgentEventMap["message-delivered"]) => {
    const own = !event.subagentId || event.subagentId === subagentId;
    const { message } = event;
    if (!own || message.origin !== "subagent-completed") return;
    let payload: unknown;
    try {
      payload = JSON.parse(message.text);
    } catch {
      return;
    }
    const started = spawned.get(message.from.sessionId);
    if (
      started &&
      isRecord(payload) &&
      payload.subagentId === message.from.sessionId
    ) {
      record(payload, started.input);
    }
  };
  bus.on("tool-call-complete", onCall);
  bus.on("tool-result", onResult);
  bus.on("message-delivered", onDelivered);
  return {
    list: () =>
      [...spawned].map(([childId, { agent, result, input }]) => ({
        subagentId: childId,
        agent,
        result,
        input,
        findingIds: documented.get(childId) ?? [],
        findingEndpoints: endpoints.get(childId) ?? {},
      })),
    dispose: () => {
      bus.off("tool-call-complete", onCall);
      bus.off("tool-result", onResult);
      bus.off("message-delivered", onDelivered);
    },
  };
}
