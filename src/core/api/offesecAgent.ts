import type { StreamTextResult, ToolSet } from "ai";
import {
  type CreateAgentInput,
  OffensiveSecurityAgent,
  type OffensiveSecurityAgentInput,
} from "../harness";
import { startAgentExecution } from "../runtime/agentExecution";
import {
  type SteerInput,
  type SteerResult,
  TurnSteering,
} from "../runtime/turnSteering";
import type { SessionInfo } from "../session";
import {
  persistRootReasoningOverride,
  resolveRootReasoning,
} from "./reasoning";

export interface RunAgentResult {
  streamResult: StreamTextResult<ToolSet, Record<string, unknown>, never>;
  session: SessionInfo;
  messages?: import("ai").ModelMessage[];
}

/**
 * Run the offensive security agent, consuming its stream to completion.
 *
 * Accepts either a full {@link OffensiveSecurityAgentInput} (with a
 * pre-existing session) or a {@link CreateAgentInput} where `session`
 * is optional and will be auto-created.
 *
 * Returns the stream result **and** the session so callers can access a
 * session that was auto-created by the factory.
 */
export async function runOffensiveSecurityAgent(
  input: (OffensiveSecurityAgentInput | CreateAgentInput) & {
    onSessionReady?: (session: SessionInfo) => void;
    onAgentReady?: (agent: OffensiveSecurityAgent) => void;
  },
): Promise<RunAgentResult> {
  if (input.mode !== "default-v2") return executeAgent(input);
  let release!: () => void;
  const completed = new Promise<void>((resolve) => {
    release = resolve;
  });
  const path = input.session?.rootPath;
  const previous = path ? researchRuns.get(path) : undefined;
  if (path) researchRuns.set(path, completed);
  let ownedPath = path;
  try {
    await previous;
    input.abortSignal?.throwIfAborted();
    return await executeAgent({
      ...input,
      onSessionReady: (session) => {
        ownedPath = session.rootPath;
        if (!path) researchRuns.set(session.rootPath, completed);
        input.onSessionReady?.(session);
      },
    });
  } finally {
    release();
    if (ownedPath && researchRuns.get(ownedPath) === completed)
      researchRuns.delete(ownedPath);
  }
}

const researchRuns = new Map<string, Promise<void>>();

async function executeAgent(
  input: Parameters<typeof runOffensiveSecurityAgent>[0],
): Promise<RunAgentResult> {
  const resolved = resolveRootReasoning(input);
  const persisted = persistRootReasoningOverride(input);
  input = persisted ? { ...resolved, session: await persisted } : resolved;
  const agent = input.session
    ? new OffensiveSecurityAgent(input as OffensiveSecurityAgentInput)
    : await OffensiveSecurityAgent.create(input as CreateAgentInput);

  input.onSessionReady?.(agent.session);
  input.onAgentReady?.(agent);

  const execution = startAgentExecution(agent);
  try {
    await execution.result;
  } catch (error) {
    if (input.mode === "default-v2") await execution.abortAndDrain();
    throw error;
  }
  if (input.mode === "default-v2") await execution.drained;
  return {
    streamResult: agent.streamResult,
    session: agent.session,
    ...(input.mode === "default-v2" ? { messages: agent.conversation } : {}),
  };
}

/** Either agent-input shape, minus the abort signal the client owns. */
export type OffensiveSecurityAgentClientInput = (
  | Omit<OffensiveSecurityAgentInput, "abortSignal">
  | Omit<CreateAgentInput, "abortSignal">
) & {
  abortSignal?: never;
  onSessionReady?: (session: SessionInfo) => void;
  onAgentReady?: never;
};

/**
 * Owns the abort signal for one run, so cancellation is available immediately —
 * including while `run` is still awaiting async session creation. Single-use:
 * a second `run` throws; create a fresh client per run.
 */
export function createOffensiveSecurityAgentClient(): {
  readonly turnId: string;
  steer: (input: SteerInput) => Promise<SteerResult>;
  run: (input: OffensiveSecurityAgentClientInput) => Promise<RunAgentResult>;
  abort: () => Promise<void>;
  /** Ends the model step in flight so a message already in the run's inbox is read now; false when nothing could be interrupted. */
  interrupt: () => boolean;
} {
  const controller = new AbortController();
  const steering = new TurnSteering();
  let agent: OffensiveSecurityAgent | undefined;
  let started = false;
  let running: Promise<RunAgentResult> | undefined;
  return {
    turnId: steering.turnId,
    steer: (input) => steering.steer(input),
    run(input) {
      if (started) {
        throw new Error(
          "Offensive security agent client already started a run — create a new client per run",
        );
      }
      started = true;
      running = runOffensiveSecurityAgent({
        ...input,
        abortSignal: controller.signal,
        steering: input.mode === "default-v2" ? steering : undefined,
        onAgentReady: (ready) => {
          agent = ready;
        },
      }).finally(() => steering.close());
      return running;
    },
    async abort() {
      steering.close();
      controller.abort();
      await running?.catch(() => {});
    },
    interrupt() {
      return agent?.interrupt() ?? false;
    },
  };
}
