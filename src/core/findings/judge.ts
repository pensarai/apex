/**
 * Finding Judge
 *
 * Agentic validation for submitted findings. The judge runs after the POC
 * exits successfully and before persistence to catch hallucinated findings,
 * hardcoded evidence, and mismatched claims.
 */

import { findingJudgeConfig } from "../agents/finding-judge/config";
import {
  type JudgeAnswer,
  normalizeJudgeResult,
} from "../agents/finding-judge/decision";
import type {
  FindingJudgeInput,
  NormalizedFindingJudgeResult,
} from "../agents/finding-judge/types";
import type { AIModel } from "../ai";
import type { ChildDeadlineResult } from "../harness/agentSpawn";
import {
  type InheritedRuntime,
  inheritRuntime,
} from "../harness/inheritRuntime";
import { createLogger } from "../logger/structured";
import type { ToolContext } from "../tools";
import { scopedLogger } from "../util/lazyLogger";

const log = scopedLogger(() => createLogger("FindingJudge"));

export {
  groundJudgeDecision,
  type JudgeAnswer,
  normalizeJudgeResult,
} from "../agents/finding-judge/decision";
export type {
  FindingJudgeAgentOutput,
  FindingJudgeInput,
  FindingJudgeResult,
  FindingType,
  NormalizedFindingJudgeResult,
} from "../agents/finding-judge/types";

export type FindingJudgeRuntimeContext = Pick<
  ToolContext,
  | "session"
  | "authConfig"
  | "abortSignal"
  | "eventBus"
  | "sandbox"
  | "backends"
  | "callbacks"
  | "target"
  | "enableThinking"
  | "thinkingEffort"
  | "fallbackModel"
  | "openAIReasoningEffort"
  | "reasoning"
  | "environmentVariables"
  | "secretValues"
> &
  Partial<InheritedRuntime> & {
    model: AIModel;
    /**
     * Subagent id used to tag the judge's own stream events. Callers that
     * spawn the judge as a nested subagent must pass the same id they
     * emitted in the `subagent-spawn` lifecycle event so the live UI and
     * persisted logs line up. Defaults to `"finding-judge"`.
     */
    subagentId?: string;
    /** Human-readable label for readable OTel span names. Defaults to "Finding Judge". */
    subagentName?: string;
  };

/**
 * Validate a vulnerability finding by running a bounded verifier agent.
 *
 * An infrastructure failure is an inconclusive decision: the claim is neither
 * published nor contradicted.
 */
export async function judgeFinding(
  input: FindingJudgeInput,
  ctx: FindingJudgeRuntimeContext,
): Promise<NormalizedFindingJudgeResult> {
  try {
    // Lazy import avoids the tool-registry cycle:
    // tools -> documentFinding -> judge -> agentRunner -> registry -> tools.
    const { createAgentFromConfig } = await import("../harness/agentRunner");
    const agentInput = {
      finding: input,
      model: ctx.model,
      fallbackModel: ctx.fallbackModel,
      session: ctx.session,
      authConfig: ctx.authConfig,
      abortSignal: ctx.abortSignal,
      eventBus: ctx.eventBus,
      subagentId: ctx.subagentId,
      subagentName: ctx.subagentName,
      sandbox: ctx.sandbox,
      ...inheritRuntime(ctx),
      callbacks: ctx.callbacks,
      target: input.target ?? ctx.target ?? ctx.session.targets[0],
      enableThinking: ctx.enableThinking,
      thinkingEffort: ctx.thinkingEffort,
      openAIReasoningEffort: ctx.openAIReasoningEffort,
      reasoning: ctx.reasoning,
      environmentVariables: ctx.environmentVariables,
      secretValues: ctx.secretValues,
    };
    const agent = createAgentFromConfig<NormalizedFindingJudgeResult>(
      findingJudgeConfig,
      agentInput,
      agentInput,
    );

    const result = await agent.consume();
    if (!result) {
      throw new Error("Finding judge agent finished without a response.");
    }

    return normalizeJudgeResult(result);
  } catch (err: unknown) {
    const fallback = createJudgeFailureResult(err, ctx.model);
    log.warn("Agentic validation failed", {
      model: fallback.error?.model,
      type: fallback.error?.type,
      message: fallback.error?.message,
    });
    return fallback;
  }
}

/**
 * A judge stopped at its time budget: the answer it gave while wrapping up,
 * or, without one, an inconclusive timeout. Running out of time never
 * contradicts a claim.
 */
export function judgeResultAtDeadline(
  stopped: ChildDeadlineResult,
  model: AIModel | undefined,
): NormalizedFindingJudgeResult {
  if (stopped.result)
    return normalizeJudgeResult(stopped.result as JudgeAnswer);
  return createJudgeFailureResult(
    Object.assign(new Error(stopped.message), { name: "TimeoutError" }),
    model,
  );
}

export function createJudgeFailureResult(
  err: unknown,
  model: AIModel | undefined,
): NormalizedFindingJudgeResult & { valid: false } {
  const errObj =
    typeof err === "object" && err !== null
      ? (err as Record<string, unknown>)
      : {};
  const message = err instanceof Error ? err.message : String(err);
  const type = err instanceof Error ? err.constructor.name : typeof err;
  const stack = err instanceof Error ? err.stack : undefined;
  const statusCode = errObj.status ?? errObj.statusCode ?? errObj.code;
  const statusStr = statusCode != null ? ` [status=${statusCode}]` : "";
  const isAbort =
    err instanceof Error &&
    (err.name === "AbortError" ||
      err.name === "TimeoutError" ||
      err.constructor.name === "DOMException");
  const timedOut = isAbort || /timed? ?out/i.test(message);
  const confidence = isAbort ? 0.3 : 0.4;
  const diagnostic = `${type}${statusStr}: ${message.substring(0, 200)}`;

  return {
    decision: "inconclusive",
    unavailableReason: timedOut ? "judge-timeout" : "judge-unavailable",
    valid: false,
    findingType: "informational",
    confidence,
    reasoning: `Agentic finding judge could not complete (${diagnostic}). The claim stays unverified: it is not published, and nothing contradicted it.`,
    concerns: [
      "Agentic judge infrastructure failed before producing a completed verification judgment.",
      "The submitted PoC may have executed successfully, but the judge did not independently verify that it proves a material vulnerability.",
    ],
    verificationSteps: [],
    toolEvidence: [],
    reproducedPoc: false,
    webResearchUsed: false,
    limitations: [
      "No independent judge verification was completed due to infrastructure failure.",
    ],
    error: {
      message: `${message}${statusStr}`,
      type,
      model: String(model ?? "undefined"),
      stack: stack?.substring(0, 500),
    },
  };
}
