import type { AgentEventBus, AgentEventMap } from "../eventBus";
import { type RecordedEvent, replayThenSubscribe } from "./recordedEvents";

const DOCUMENT_TOOL = "document_vulnerability";

/** The finding ids an agent documented, as its event bus reported them. */
export interface DocumentedFindings {
  /** Finding file names without extension, in the order they were saved. */
  readonly ids: readonly string[];
  /** Stops listening; `ids` stays readable. */
  dispose(): void;
}

/** A successful `document_vulnerability` result that saved a vulnerability. */
function savedVulnerability(
  result: unknown,
): { filepath: string; title?: string } | undefined {
  if (typeof result !== "object" || result === null) return undefined;
  const { success, filepath, finding } = result as {
    success?: unknown;
    filepath?: unknown;
    finding?: {
      title?: unknown;
      judge?: { findingType?: unknown };
    };
  };
  if (
    success !== true ||
    typeof filepath !== "string" ||
    finding?.judge?.findingType !== "vulnerability"
  )
    return undefined;
  return {
    filepath,
    ...(typeof finding.title === "string" ? { title: finding.title } : {}),
  };
}

/** The id of the vulnerability a `document_vulnerability` result saved. */
export function documentedFindingId(result: unknown): string | undefined {
  const saved = savedVulnerability(result);
  if (!saved) return undefined;
  const { filepath } = saved;
  const name = filepath.split(/[\\/]/).pop() ?? "";
  return name.replace(/\.(md|json)$/, "") || undefined;
}

/**
 * Records the findings one agent documents, from successful
 * `document_vulnerability` results on its bus. Direct and code-mode calls
 * both emit `tool-result`; results from the agent's own children are skipped
 * when `subagentId` is given. `recorded` replays a continued run's earlier
 * events through the same handler.
 * @public Consumed by Console's durable subagent runtime.
 */
export function trackDocumentedFindings(
  bus: AgentEventBus,
  subagentId?: string,
  recorded: readonly RecordedEvent[] = [],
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
  const dispose = replayThenSubscribe(
    bus,
    { "tool-result": onResult },
    recorded,
  );
  return { ids, dispose };
}

const SPAWN_TOOL = "spawn_agent";

/**
 * The finding titles an agent's earlier executions documented, as the tools
 * that record them live added them: a vulnerability `document_vulnerability`
 * saved, and the findings a `spawn_pentest_agent` worker documented.
 */
export function recordedFindingTitles(
  recorded: readonly RecordedEvent[],
  subagentId?: string,
): string[] {
  const titles: string[] = [];
  for (const { event, payload } of recorded) {
    if (event !== "tool-result") continue;
    if (subagentId && payload.subagentId && payload.subagentId !== subagentId)
      continue;
    const result = payload.result as {
      success?: unknown;
      finding?: { title?: unknown; judge?: { findingType?: unknown } };
      findingTitles?: unknown;
    } | null;
    if (result?.success !== true) continue;
    if (payload.toolName === DOCUMENT_TOOL) {
      const saved = savedVulnerability(result);
      if (typeof saved?.title === "string") titles.push(saved.title.trim());
    }
    if (
      payload.toolName === "spawn_pentest_agent" &&
      Array.isArray(result.findingTitles)
    )
      titles.push(
        ...result.findingTitles.filter(
          (title): title is string => typeof title === "string",
        ),
      );
  }
  return titles;
}

/** A child an agent ran with `spawn_agent`, as the agent's bus reported it. */
export interface SpawnedAgentResult {
  subagentId: string;
  agent: string;
  /** The child's best result: its latest, unless that failed or stopped after an earlier one succeeded. */
  result: Readonly<Record<string, unknown>>;
  /** Every result the parent received for the child, oldest first: the start, then one per execution. */
  results: readonly Readonly<Record<string, unknown>>[];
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

/** A finished result that succeeded; a background start's acknowledgement is not one. */
function succeeded(result: Readonly<Record<string, unknown>>): boolean {
  return result.success === true && result.status !== "running";
}

/**
 * Records the children one agent ran by name and the findings each documented,
 * so a hook can check what the agent claims about them against what happened.
 * `recorded` replays a continued run's earlier events through the same handlers.
 * @public Consumed by Console's durable subagent runtime.
 */
export function trackSpawnedAgents(
  bus: AgentEventBus,
  subagentId?: string,
  recorded: readonly RecordedEvent[] = [],
): SpawnedAgents {
  const spawned = new Map<
    string,
    {
      agent: string;
      result: Record<string, unknown>;
      results: Record<string, unknown>[];
      input: unknown;
    }
  >();
  const documented = new Map<string, string[]>();
  const endpoints = new Map<string, Record<string, string>>();
  const documentEndpoints = new Map<string, string>();
  const inputs = new Map<string, unknown>();
  const record = (result: unknown, input: unknown) => {
    if (!isRecord(result)) return;
    const { subagentId: childId, agent } = result;
    if (typeof childId !== "string" || !childId || typeof agent !== "string") {
      return;
    }
    const prior = spawned.get(childId);
    // A later failure or stop does not undo a result that already succeeded.
    const best =
      prior && succeeded(prior.result) && !succeeded(result)
        ? prior.result
        : result;
    spawned.set(childId, {
      agent,
      result: best,
      results: [...(prior?.results ?? []), result],
      input: prior ? prior.input : input,
    });
  };
  // A background child's completion carries the payload a blocking spawn_agent returns.
  const completed = (childId: string, payload: unknown) => {
    const started = spawned.get(childId);
    if (started && isRecord(payload) && payload.subagentId === childId) {
      record({ agent: started.agent, ...payload }, started.input);
    }
  };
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
    completed(message.from.sessionId, payload);
  };
  const dispose = replayThenSubscribe(
    bus,
    {
      "tool-call-complete": onCall,
      "tool-result": onResult,
      "message-delivered": onDelivered,
    },
    recorded,
  );
  return {
    list: () =>
      [...spawned].map(([childId, { agent, result, results, input }]) => ({
        subagentId: childId,
        agent,
        result,
        results,
        input,
        findingIds: documented.get(childId) ?? [],
        findingEndpoints: endpoints.get(childId) ?? {},
      })),
    dispose,
  };
}
