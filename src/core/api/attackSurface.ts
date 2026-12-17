import {
  type AttackSurfaceAgentInput,
  type AttackSurfaceResult,
  blackboxAttackSurfaceConfig,
} from "../agents/blackbox-attack-surface/config";
import type { WhiteboxAttackSurfaceResult } from "../agents/whitebox-attack-surface/types";
import { createAgentFromConfig } from "../harness/agentRunner";
import { runWhiteboxAttackSurfaceWorkflow } from "../workflows/whiteboxAttackSurface";

// ---------------------------------------------------------------------------
// Unified input — accepts both blackbox and whitebox configurations
// ---------------------------------------------------------------------------

export type AttackSurfaceInput = AttackSurfaceAgentInput;

// ---------------------------------------------------------------------------
// Convenience runners
// ---------------------------------------------------------------------------

/**
 * Run the appropriate attack surface agent based on the input.
 *
 * - If `cwd` is provided, runs the **whitebox** agent which analyzes
 *   source code directly to map endpoints and pages.
 * - Otherwise, runs the **blackbox** agent which probes a live target
 *   from the outside.
 *
 * `target` is always required (the live URL to test against).
 */
export async function runAttackSurfaceAgent(
  input: AttackSurfaceAgentInput,
): Promise<AttackSurfaceResult | WhiteboxAttackSurfaceResult> {
  const isWhitebox = "cwd" in input && !!input.cwd;

  if (isWhitebox) {
    return runWhiteboxAttackSurface(
      input as AttackSurfaceAgentInput & { cwd: string },
    );
  }

  return runBlackboxAttackSurface(input);
}

// ---------------------------------------------------------------------------
// Blackbox (live target probing)
// ---------------------------------------------------------------------------

async function runBlackboxAttackSurface(
  input: AttackSurfaceAgentInput,
): Promise<AttackSurfaceResult> {
  const agent = createAgentFromConfig<AttackSurfaceResult>(
    blackboxAttackSurfaceConfig,
    input,
    input,
  );

  const { results, targets, resultsPath, assetsPath } = await agent.consume();

  console.log(`\nIdentified ${targets.length} targets for deep testing`);
  console.log(`Results: ${resultsPath}`);
  console.log(`Assets: ${assetsPath}`);

  return { results, targets, resultsPath, assetsPath };
}

// ---------------------------------------------------------------------------
// Generalized (origin-driven, app-level threat models)
// ---------------------------------------------------------------------------

export type {
  GeneralizedAttackSurfaceAgentInput,
  GeneralizedAttackSurfaceResult,
} from "../agents/generalized-attack-surface/task";

// ---------------------------------------------------------------------------
// Whitebox (source code analysis)
// ---------------------------------------------------------------------------

async function runWhiteboxAttackSurface(
  input: AttackSurfaceAgentInput & { cwd: string },
): Promise<WhiteboxAttackSurfaceResult> {
  const result = await runWhiteboxAttackSurfaceWorkflow({
    codebasePath: input.cwd,
    model: input.model,
    fallbackModel: input.fallbackModel,
    session: input.session,
    authConfig: input.authConfig,
    abortSignal: input.abortSignal,
    attackSurfaceRegistry: input.attackSurfaceRegistry,
    eventBus: input.eventBus,
    surfaceIntegrationEnabled: input.surfaceIntegrationEnabled,
    enableThinking: input.enableThinking,
    thinkingEffort: input.thinkingEffort,
    openAIReasoningEffort: input.openAIReasoningEffort,
    reasoning: input.reasoning,
  });

  console.log(
    `\nWhitebox analysis complete: ${result.summary.totalApps} apps, ` +
      `${result.summary.totalApiEndpoints} API endpoints, ` +
      `${result.summary.totalPages} pages`,
  );

  return result;
}
