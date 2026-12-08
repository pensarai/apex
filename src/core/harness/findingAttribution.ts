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
