import { join } from "node:path";
import {
  finishUpdate,
  type ReconUpdate,
  startUpdate,
} from "../../attack-surface/reconUpdate";
import type {
  AttackSurfaceAnalysisResults,
  PentestTarget,
} from "../../attack-surface/types";
import type { SpecializedAgentInput } from "../../harness";
import { createAgentFromConfig } from "../../harness/agentRunner";
import { createLocalTaskStore, getTaskStore, withTaskStore } from "../../tasks";
import { describeDocumentedTopology } from "../../tools/documentTopology";
import type { TopologyChangeSet } from "../../tools/topologyRecords";
import { generalizedAttackSurfaceConfig } from "./config";

/** A built client app the host placed in the session workspace before the run. */
export interface ClientArtifact {
  /** Stable id; the client component's artifact reference carries it. */
  id: string;
  /** Display name, e.g. the app's store name. */
  name: string;
  platform: "android" | "ios";
  /** Location of the APK or IPA inside the session workspace. */
  path: string;
}

export interface GeneralizedAttackSurfaceAgentInput
  extends SpecializedAgentInput {
  /** The primary origin to map — a domain, IP address, or URL. Further origins come from `session.targets`. */
  target: string;
  /**
   * Tool names to drop from the orchestrator roster. A host whose runtime
   * cannot yet back a capability (e.g. durable multi-repo clone or durable
   * recon-worker fan-out) excludes those tools so the agent never calls a tool
   * the environment can't fulfill.
   */
  excludeTools?: string[];
  /**
   * Set when an earlier pass stopped before its report: what is already
   * documented, so this pass continues instead of starting over.
   */
  continuation?: string;
  /** Client binaries to map alongside the origins and repositories. */
  clientArtifacts?: ClientArtifact[];
  /** Re-map from an earlier run's map instead of from scratch. */
  update?: ReconUpdate;
  /** Set by {@link runGeneralizedReconToReport}: the update section of the prompt. */
  updateBrief?: string;
}

/** Typed result returned by an agent's `consume()`. */
export interface GeneralizedAttackSurfaceResult {
  results: AttackSurfaceAnalysisResults | null;
  targets: PentestTarget[];
  resultsPath: string;
  assetsPath: string;
  /** Update runs: what changed relative to the baseline. */
  changeSet?: TopologyChangeSet;
  changesPath?: string;
  /** Update runs the agent did not need to run for, and why. */
  skipped?: string;
}

/** Passes allowed after the first when a pass stops before its report. */
export const MAX_RECON_CONTINUATIONS = 3;

/**
 * Run the generalized agent until it writes its report.
 *
 * A model step with no tool call ends a pass, so a model that pauses to think
 * (or returns nothing) would end the run having documented little. The
 * session holds everything documented so far, so a continuation pass is told
 * what exists and what review_topology still flags, and picks up from there.
 * After {@link MAX_RECON_CONTINUATIONS} passes without a report the run fails.
 * Hosts that own continuation can disable these extra passes.
 */
export async function runGeneralizedReconToReport(
  input: GeneralizedAttackSurfaceAgentInput,
  createAgent: (input: GeneralizedAttackSurfaceAgentInput) => {
    consume(): Promise<GeneralizedAttackSurfaceResult>;
  } = (i) =>
    createAgentFromConfig<GeneralizedAttackSurfaceResult>(
      generalizedAttackSurfaceConfig,
      i,
      i,
    ),
  options: { continueWithoutReport?: boolean } = {},
): Promise<GeneralizedAttackSurfaceResult> {
  const maxContinuations =
    options.continueWithoutReport === false ? 0 : MAX_RECON_CONTINUATIONS;
  const root = input.session.rootPath;
  let first = input;
  if (input.update) {
    const start = startUpdate(
      input.update,
      root,
      !!input.clientArtifacts?.length,
      [input.target, ...input.session.targets],
    );
    if (start.skip)
      return {
        results: null,
        targets: [],
        resultsPath: join(root, "attack-surface-results.json"),
        assetsPath: join(root, "assets"),
        skipped: start.skip,
        ...finishUpdate(input.update, root, input.session.id),
      };
    first = { ...input, updateBrief: start.brief };
  }
  const executePasses = async (): Promise<GeneralizedAttackSurfaceResult> => {
    let result = await createAgent(first).consume();
    for (let pass = 1; !result.results && pass <= maxContinuations; pass++) {
      result = await createAgent({
        ...first,
        continuation: describeDocumentedTopology(root, pass),
      }).consume();
    }
    if (!result.results)
      throw new Error(
        `Generalized recon for ${input.target} stopped before create_attack_surface_report after ${maxContinuations} continuation passes (session ${input.session.id})`,
      );
    return input.update
      ? { ...result, ...finishUpdate(input.update, root, input.session.id) }
      : result;
  };

  if (getTaskStore(input.session.id)) return executePasses();
  return withTaskStore(
    createLocalTaskStore(join(root, "tasks"), input.session.id),
    executePasses,
  );
}
