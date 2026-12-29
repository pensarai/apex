import type { LanguageModelMiddleware, ToolSet } from "ai";
import type { InferenceRecorder, UsageRecorder } from "../ai";
import type { ConnectorToolProvider } from "../connectors";
import { AgentEventBus } from "../eventBus";
import type { RunContextRecorder } from "../runtime/runContext";
import type { ToolExecutionRecorder } from "../runtime/runToolStore";
import type { CallbackBackend, ToolBackends } from "../tools/backends/types";
import type { EmailAdapterResolver } from "../tools/email/adapters";
import type { UnifiedSandbox } from "../tools/sandbox";
import type { SmsInbox } from "../tools/smsInbox";
import {
  type AgentHooks,
  OffensiveSecurityAgent,
  type SpecializedAgentInput,
} from ".";
import type { AgentDefinition } from "./defineAgent";
import type { IncompleteStructuredResponse } from "./offensiveSecurityAgent";
import type { SubagentSpawner } from "./subagentSpawner";
import type { FindingPolicy, StreamIdFactory } from "./types";

/**
 * {@link AgentHooks} with every key required (value types keep their
 * `| undefined`). Hand-listed, not mapped from {@link AgentHooks}, so that
 * adding a field there without updating this type — and {@link assembleAgentHooks}
 * below — fails `tsc` instead of a review: the compile-time guarantee behind
 * "dropping a hook is a type error".
 */
export interface RequiredAgentHooks {
  taskStore: AgentHooks["taskStore"];
  remainingPrimarySteps: AgentHooks["remainingPrimarySteps"];
  onTurnCandidate: AgentHooks["onTurnCandidate"];
  findingPolicy: FindingPolicy | undefined;
  toolExecutionContext: AgentHooks["toolExecutionContext"];
  toolProtocol: AgentHooks["toolProtocol"];
  directTools: AgentHooks["directTools"];
  nestedTools: AgentHooks["nestedTools"];
  onCodeCellComplete: AgentHooks["onCodeCellComplete"];
  backends: ToolBackends | undefined;
  subagentSpawner: SubagentSpawner | undefined;
  languageModelMiddleware:
    | LanguageModelMiddleware
    | LanguageModelMiddleware[]
    | undefined;
  inferenceRecorder: InferenceRecorder | undefined;
  contextRecorder: RunContextRecorder | undefined;
  toolExecutionRecorder: ToolExecutionRecorder | undefined;
  usageRecorder: UsageRecorder | undefined;
  streamIdFactory: StreamIdFactory | undefined;
  smsInbox: SmsInbox | undefined;
  emailAdapterFor: EmailAdapterResolver | undefined;
  callbacks: CallbackBackend | undefined;
  abortSignal: AbortSignal | undefined;
  extraTools: ToolSet | undefined;
  connectorTools: ConnectorToolProvider | undefined;
  sandbox: UnifiedSandbox | undefined;
}

/**
 * The ONE place every hook is named. {@link AgentRuntime} calls this once
 * and spreads the result into the underlying `OffensiveSecurityAgent`
 * (which threads it into `streamResponse`); the AI layer's
 * `generateObjectResponse` reads the same `languageModelMiddleware` /
 * `usageRecorder` pair for structured-output callers (`cvssScorer`,
 * `findings/registry`'s semantic dedup) that never go through this runtime.
 */
export function assembleAgentHooks(opts: AgentHooks): RequiredAgentHooks {
  return {
    taskStore: opts.taskStore,
    remainingPrimarySteps: opts.remainingPrimarySteps,
    onTurnCandidate: opts.onTurnCandidate,
    findingPolicy: opts.findingPolicy,
    toolExecutionContext: opts.toolExecutionContext,
    toolProtocol: opts.toolProtocol,
    directTools: opts.directTools,
    nestedTools: opts.nestedTools,
    onCodeCellComplete: opts.onCodeCellComplete,
    backends: opts.backends,
    subagentSpawner: opts.subagentSpawner,
    languageModelMiddleware: opts.languageModelMiddleware,
    inferenceRecorder: opts.inferenceRecorder,
    contextRecorder: opts.contextRecorder,
    toolExecutionRecorder: opts.toolExecutionRecorder,
    usageRecorder: opts.usageRecorder,
    streamIdFactory: opts.streamIdFactory,
    smsInbox: opts.smsInbox,
    emailAdapterFor: opts.emailAdapterFor,
    callbacks: opts.callbacks,
    abortSignal: opts.abortSignal,
    extraTools: opts.extraTools,
    connectorTools: opts.connectorTools,
    sandbox: opts.sandbox,
  };
}

function mergeExtraTools(
  fromHooks: ToolSet | undefined,
  fromDefinition: ToolSet | undefined,
): ToolSet | undefined {
  if (!fromHooks && !fromDefinition) return undefined;
  return { ...fromHooks, ...fromDefinition };
}

/** Builds a specialized agent while forwarding every execution hook. */
export class AgentRuntime<
  TOpts extends SpecializedAgentInput,
  TResult = void,
  TState = void,
> extends OffensiveSecurityAgent<TResult> {
  private readonly disposeState: () => void;

  constructor(
    definition: AgentDefinition<TOpts, TResult, TState>,
    callerOpts: TOpts,
  ) {
    // The bus exists before createState, so state can subscribe to it.
    const opts = {
      ...callerOpts,
      eventBus: callerOpts.eventBus ?? new AgentEventBus(),
    };
    const state = (definition.createState?.(opts) ?? undefined) as TState;
    const resolveResult = definition.resolveResult;
    const disposeState = () => definition.dispose?.(state);

    try {
      const onTurnCandidate = definition.onTurnCandidate?.(opts, state);
      if (
        onTurnCandidate &&
        opts.onTurnCandidate &&
        onTurnCandidate !== opts.onTurnCandidate
      )
        throw new Error("An agent cannot bind two turn-candidate hosts");
      super({
        ...opts,
        ...assembleAgentHooks(opts),
        onTurnCandidate: onTurnCandidate ?? opts.onTurnCandidate,
        system: definition.system?.(opts, state),
        prompt: definition.prompt(opts, state),
        activeTools: definition.activeTools(opts, state),
        responseSchema: definition.responseSchema?.(opts, state),
        recoverIncompleteResponse: definition.recoverIncompleteResponse,
        citesToolCalls: definition.citesToolCalls,
        validateResponse: definition.validateResponse?.(opts, state),
        runEndingTools: definition.runEndingTools?.(opts, state),
        stopWhen: definition.stopWhen?.(opts, state) ?? opts.stopWhen,
        extraTools: mergeExtraTools(
          opts.extraTools,
          definition.extraTools?.(opts, state),
        ),
        resolveResult: resolveResult
          ? (streamResult, validatedResponse) =>
              resolveResult(opts, state, streamResult, validatedResponse)
          : undefined,
        target: definition.target?.(opts, state) ?? opts.target,
        grpc: definition.grpc?.(opts, state) ?? opts.grpc,
        browserEngine:
          definition.browserEngine?.(opts, state) ?? opts.browserEngine,
        agentCwd: definition.agentCwd?.(opts, state) ?? opts.agentCwd,
        fileWorkspaceRoot:
          definition.fileWorkspaceRoot?.(opts, state) ?? opts.fileWorkspaceRoot,
        systemScope: definition.systemScope?.(opts, state) ?? opts.systemScope,
        documentedFindingTitles: definition.documentedFindingTitles?.(
          opts,
          state,
        ),
        subagentId: definition.subagentId?.(opts, state) ?? opts.subagentId,
        subagentName:
          definition.subagentName?.(opts, state) ?? opts.subagentName,
        mode: definition.mode?.(opts, state) ?? opts.mode,
        onStepFinish:
          definition.onStepFinish?.(opts, state) ?? opts.onStepFinish,
      });
    } catch (error) {
      disposeState();
      throw error;
    }
    this.disposeState = disposeState;
  }

  override async consume(options: {
    allowIncomplete: true;
  }): Promise<TResult | IncompleteStructuredResponse>;
  override async consume(): Promise<TResult>;
  override async consume(options?: {
    allowIncomplete: true;
  }): Promise<TResult | IncompleteStructuredResponse> {
    try {
      return options ? await super.consume(options) : await super.consume();
    } finally {
      this.disposeState();
    }
  }
}
