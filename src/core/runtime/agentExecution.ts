export type AgentExecutionHandle<TResult> = {
  /** The run's structured result; may settle before {@link drained}. */
  result: Promise<TResult>;
  /** Force-disconnect owned resources + await drain. Idempotent; never throws. */
  abortAndDrain: () => Promise<void>;
  /** Completes after teardown; rejects when persistence fails after an early result. */
  drained: Promise<void>;
};

type ExecutableAgent<TResult> = {
  consume(): Promise<TResult>;
  drained: Promise<void>;
  abortAndDrain(): Promise<void>;
};

export function startAgentExecution<TResult>(
  agent: ExecutableAgent<TResult>,
  consume: () => Promise<TResult> = () => agent.consume(),
): AgentExecutionHandle<TResult> {
  const result = consume();
  return {
    result,
    abortAndDrain: () => agent.abortAndDrain(),
    // `drained` is reassigned inside consume(); read it only after execution
    // started, or the handle would capture the pre-run placeholder promise.
    drained: agent.drained,
  };
}
