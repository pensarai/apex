import { getSavedReasoning } from "../../../core/cli/reasoning";
import type { PendingModelLoad } from "../../../core/eventBus";
import type { FindingPolicy } from "../../../core/harness";
import { useToast } from "../../context/toast";
/**
 * Operator Dashboard
 *
 * Interactive operator mode that uses the OffensiveSecurityAgent
 * with streaming message display and chat input.
 * Reuses MessageList and InputArea from the shared/chat components.
 */

import { randomUUID } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { isAbsolute, join, resolve } from "node:path";
import type { BoxRenderable } from "@opentui/core";
import { useKeyboard } from "@opentui/react";
import { hasToolCall, type ModelMessage, stepCountIs } from "ai";
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  useSyncExternalStore,
} from "react";
import { buildAuthConfig, normalizeStepUsage } from "../../../core/ai";
import {
  createOffensiveSecurityAgentClient,
  type RunAgentResult,
} from "../../../core/api";
import type { ConnectorToolProvider } from "../../../core/connectors";
import {
  continuationMessage,
  createFileGoalHost,
  createGoal,
  createUpdateGoalTool,
  endGoal,
  GOAL_LIMITS,
  type Goal,
  type GoalNext,
  goalPromptSection,
  goalStopCondition,
  isGoalControlMessage,
  kickoffMessage,
  newGoalSchema,
  readGoalFile,
  scheduleGoalNext,
  settleGoalTurn,
  turnFactsFromMessages,
  UPDATE_GOAL_TOOL_NAME,
  writeGoalFile,
} from "../../../core/goals";
import type {
  AgentInbox,
  AskUserQuestion,
  AskUserQuestionAnswer,
  AskUserQuestionsResult,
} from "../../../core/harness";
import {
  AgentEventBus,
  type AgentMode,
  ALL_TOOL_NAMES,
  ASK_USER_QUESTIONS_TOOL_NAME,
  inboxFor,
  inProcessSubagentSpawner,
  PLAN_MODE_TOOL_NAMES,
  SKILL_TOOL_NAMES,
} from "../../../core/harness";
import { formatParseError, parseHeaderLine } from "../../../core/http/parse";
import {
  isSensitiveHeaderName,
  renderHeaderValue,
} from "../../../core/http/types";
import type { LocalMcpProvider } from "../../../core/mcpConnectors";
import type { OperatorMode, PendingApproval } from "../../../core/operator";
import {
  ApprovalGate,
  createInitialOperatorState,
  OPERATOR_MODE_CYCLE,
  type OperatorSessionState,
} from "../../../core/operator";
import {
  planFilePath as getPlanFilePath,
  hasPlan,
  readPlan,
} from "../../../core/plan";
import {
  prepareConversationMessages,
  type SessionConfig,
  type SessionInfo,
  sessions,
} from "../../../core/session";
import {
  readExecutionMetrics,
  writeExecutionMetrics,
} from "../../../core/session/execution-metrics";
import {
  convertModelMessagesToUI,
  type UIMessage,
} from "../../../core/session/persistence";
import {
  buildPentestPrompt,
  buildThreatModelPrompt,
} from "../../../core/skills/builtins";
import { useAgent } from "../../context/agent";
import { useCommand } from "../../context/command";
import { useConfig } from "../../context/config";
import { useSessionMcpServers } from "../../context/connectors";
import { useDialog } from "../../context/dialog";
import { useFocus } from "../../context/focus";
import { useHerdr } from "../../context/herdr";
import { useObfuscation } from "../../context/obfuscation";
import { useRoute } from "../../context/route";
import { MANUAL_FOR_MCP_NOTICE, resumedOperatorMode } from "../../session-mcp";
import { useTheme } from "../../theme";
import { openFileInDefaultApp } from "../../utils/open-file.js";
import type { DisplayMessage, WorkflowData } from "../agent-display";
import { InputArea } from "../chat/input-area";
import { MessageList } from "../chat/message-list";
import { QuestionsForm } from "../chat/questions-form";
import { collectScreenshotPaths, ScreenshotModal } from "../screenshot-modal";
import { deriveApprovedActionLabel, isToolMessage } from "../shared";
import {
  readPreservedConversation,
  recoverAbortedTranscript,
  rewriteToolResultOutput,
} from "./conversation";
import {
  createDisplayMessageUpdater,
  markInFlightToolsErrored,
} from "./display-state";
import { buildHerdrSnapshot, buildHomeHerdrReport } from "./herdr-state";
import {
  buildOperatorSystemPrompt,
  type DashboardStatus,
  filterOperatorAutocomplete,
  getOperatorResumeAction,
  goalStatusLine,
  resolveAbortAction,
  resolveInputFocused,
  resolveKeyboardShortcut,
  resolveOperatorAgentMode,
  resolveOperatorDefaultV2Mode,
  resolveSubmit,
  routeCommand,
  sendNow,
  shouldHandleQueuedMessageKey,
  stopSubagent,
  unreadSendNow,
} from "./logic";
import {
  createQueuedMessage,
  navigateDown,
  navigateUp,
  type QueuedMessage,
  selectionAfterRemove,
} from "./queue";
import { QueuedMessages } from "./queued-messages";
import {
  bindOperatorRunEvents,
  createDisplayEventHandlers,
  createRunEventProjections,
} from "./run-events";
import { RunTraceSession } from "./run-tracing";
import SubagentDialog from "./subagent-dialog";
import {
  createSubagentSessionHelpers,
  createSubagentStore,
  loadSubagentSessionsFromDisk,
  markSubagentsInterrupted,
} from "./subagent-state";
import { SubagentStatusBar } from "./subagent-status-bar";
import {
  WELCOME_LOGO_HEIGHT,
  WELCOME_LOGO_WIDTH,
  WelcomeLogo,
} from "./welcome-logo";
import { updateWorkflowDataMessage } from "./workflow-data";

/**
 * Operator Dashboard - interactive chat interface with the offensive security agent
 */
export default function OperatorDashboard({
  sessionId,
  initialMessage,
  initialConfig,
}: {
  sessionId?: string;
  initialMessage?: string;
  initialConfig?: {
    requireApproval?: boolean;
    target?: string;
    operatorMode?: OperatorMode;
    defaultV2Mode?: boolean;
    findingPolicy?: FindingPolicy;
    sandbox?: boolean;
    taskDriven?: boolean;
    headers?: Record<string, string>;
    promptInjectionLibrarySource?: string;
  };
}) {
  const { colors } = useTheme();
  const { toast } = useToast();
  const [modelLoading, setModelLoading] = useState<PendingModelLoad | null>(
    null,
  );
  const route = useRoute();
  const config = useConfig();
  const mcpServers = useSessionMcpServers();
  const mcpLaunchArgs = mcpServers.launchArgs;
  // This session's own MCP provider, opened when the session loads.
  const connectorToolsRef = useRef<ConnectorToolProvider | undefined>(
    undefined,
  );
  const {
    model,
    setThinking,
    setIsExecuting,
    usageStore,
    markExecuted,
    setSessionCwd,
    reasoning: preferredReasoning,
    setReasoning,
  } = useAgent();
  const {
    autocompleteOptions: allAutocompleteOptions,
    commandOptionMap,
    commandNames,
    executeCommand,
    resolveSkillContent,
    skillsRegistry,
    skillsVersion,
  } = useCommand();
  const {
    stack,
    externalDialogOpen,
    replace: replaceDialog,
    clear: clearDialog,
  } = useDialog();
  const { refocusPromptIfNoActiveEditor } = useFocus();
  const herdr = useHerdr();
  const { enabled: obfuscateEnabled } = useObfuscation();
  const [defaultV2Mode, setDefaultV2Mode] = useState(
    resolveOperatorDefaultV2Mode({
      resuming: !!sessionId,
      routeOverride: initialConfig?.defaultV2Mode,
      persistedDefault: config.data.defaultV2Mode,
      taskDriven: initialConfig?.taskDriven,
    }),
  );
  const [findingPolicy, setFindingPolicy] = useState<FindingPolicy>(
    defaultV2Mode
      ? (initialConfig?.findingPolicy ?? config.data.findingPolicy ?? "native")
      : "native",
  );
  // biome-ignore lint/correctness/useExhaustiveDependencies: `skillsVersion` is an intentional cache-buster — forces recomputation when skills are refreshed even though `skillsRegistry` (stable ref) hasn't changed.
  const autocompleteOptions = useMemo(() => {
    const commandOptions = filterOperatorAutocomplete(allAutocompleteOptions);
    const skillOptions = skillsRegistry
      .list(defaultV2Mode ? "default-v2" : undefined)
      .map((skill) => {
        const slug = `/${skill.slug}`;
        return {
          value: slug,
          label: slug,
          description: skill.manifest.description || "Skill",
        };
      });
    const operatorOnlyOptions = [
      {
        value: "/open-session",
        label: "/open-session",
        description: "Open session folder in Finder",
      },
    ];
    return [...commandOptions, ...operatorOnlyOptions, ...skillOptions];
  }, [allAutocompleteOptions, skillsRegistry, skillsVersion, defaultV2Mode]);

  // Session state
  const [session, setSession] = useState<SessionInfo | null>(null);
  // Ref mirror so handleAbort always sees the latest session even before
  // React re-renders (critical for first-message abort where setSession
  // hasn't been applied yet).
  const sessionRef = useRef<SessionInfo | null>(null);
  sessionRef.current = session;
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  // Captures an AI-generated name that arrives before the session is stored in state
  const pendingNameRef = useRef<string | null>(null);

  // Agent/status state
  const [status, setStatus] = useState<DashboardStatus>("idle");
  const abortDrainRef = useRef<Promise<void>>(Promise.resolve());
  const pendingV2InputRef = useRef<ModelMessage[]>([]);
  const failedV2Submission = useRef<{
    sessionId?: string;
    prompt: string | null;
    submissionId: string;
    newMessages: ModelMessage[];
  } | null>(null);
  const agentClientRef = useRef<ReturnType<
    typeof createOffensiveSecurityAgentClient
  > | null>(null);
  const generationRef = useRef(0);
  // goal.json is the durable copy; this holds a goal set before the session exists.
  const goalRef = useRef<Goal | null>(null);
  const goalsEnabled = config.data?.goalsEnabled !== false;
  const goalNextRef = useRef<GoalNext | null>(null);
  const resumeGoalRef = useRef(false);
  const retiredSessionRef = useRef<string | null>(null);

  // Two-stage abort: first Ctrl+C cancels the running command, second kills the agent.
  // The agent populates cancelHandle.cancel with the shell's cancel function.
  const cancelHandleRef = useRef<{ cancel: () => boolean }>({
    cancel: () => false,
  });
  const commandCancelledRef = useRef(false);

  const subagentStore = useMemo(() => createSubagentStore(), []);
  const subagentCounts = useSyncExternalStore(
    subagentStore.subscribeCounts,
    subagentStore.getCountsSnapshot,
  );
  const subagentHelpers = useMemo(
    () => createSubagentSessionHelpers(subagentStore.setState),
    [subagentStore],
  );

  // Track the message count when subagents last finished so the status bar
  // knows whether the main agent has produced new output since then.
  const messageCountAtSubagentDoneRef = useRef<number | null>(null);
  const hasRunningSubagent = subagentCounts.running > 0;
  useEffect(() => {
    if (subagentCounts.total > 0 && !hasRunningSubagent) {
      if (messageCountAtSubagentDoneRef.current === null) {
        messageCountAtSubagentDoneRef.current =
          displayMessagesRef.current.length;
      }
    } else if (hasRunningSubagent) {
      messageCountAtSubagentDoneRef.current = null;
    }
  }, [subagentCounts, hasRunningSubagent]);

  const openSubagentDialog = useCallback(() => {
    const stopChild = (childId: string) =>
      stopSubagent(inProcessSubagentSpawner, childId);
    replaceDialog(<SubagentDialog store={subagentStore} onStop={stopChild} />, {
      selfHandlesEscape: true,
      size: "large",
    });
  }, [replaceDialog, subagentStore]);

  // Messages — same pattern as pentest component
  const [messages, setRenderedMessages] = useState<DisplayMessage[]>([]);
  const displayMessagesRef = useRef<DisplayMessage[]>(messages);
  const setMessages = useMemo(
    () => createDisplayMessageUpdater(displayMessagesRef, setRenderedMessages),
    [],
  );
  // AI SDK conversation history for multi-turn continuity
  const conversationRef = useRef<ModelMessage[]>([]);
  // Input state
  const [inputValue, setInputValue] = useState("");
  const [welcomeLogoTop, setWelcomeLogoTop] = useState(0);
  const [messageAreaSize, setMessageAreaSize] = useState({
    width: 0,
    height: 0,
  });
  const handleMessageAreaSizeChange = useCallback(function (
    this: BoxRenderable,
  ) {
    setMessageAreaSize({ width: this.width, height: this.height });
  }, []);

  // Queued follow-up messages
  const [queuedMessages, setQueuedMessages] = useState<QueuedMessage[]>([]);
  const [selectedQueueIndex, setSelectedQueueIndex] = useState(-1);
  const queuedMessagesRef = useRef<QueuedMessage[]>([]);
  const sentNowRef = useRef<
    { id: string; inbox: AgentInbox; text: string; shown: DisplayMessage }[]
  >([]);

  // Keep queue ref in sync and clamp selection
  useEffect(() => {
    queuedMessagesRef.current = queuedMessages;
    if (queuedMessages.length === 0) {
      setSelectedQueueIndex(-1);
    } else if (selectedQueueIndex >= queuedMessages.length) {
      setSelectedQueueIndex(queuedMessages.length - 1);
    }
  }, [queuedMessages, selectedQueueIndex]);

  // Operator state
  const [operatorState, setOperatorState] = useState<OperatorSessionState>(() =>
    createInitialOperatorState("manual", true),
  );

  // Approval gate — created once and updated when config changes
  const approvalGateRef = useRef<ApprovalGate>(
    new ApprovalGate({
      requireApproval: (initialConfig?.operatorMode ?? "manual") === "manual",
    }),
  );
  const [pendingApprovals, setPendingApprovals] = useState<PendingApproval[]>(
    [],
  );
  const [lastApprovedAction, setLastApprovedAction] = useState<string | null>(
    null,
  );

  // Display options
  const [verboseMode, setVerboseMode] = useState(false);
  const [expandedLogs, setExpandedLogs] = useState(false);
  // Unified operator mode: combines tool availability + approval gating
  const [operatorMode, setOperatorMode] = useState<OperatorMode>(
    initialConfig?.operatorMode ?? "manual",
  );
  const agentMode: AgentMode = resolveOperatorAgentMode(
    operatorMode,
    defaultV2Mode,
  );
  const activeFindingPolicy = agentMode === "plan" ? "native" : findingPolicy;
  const requireApproval = operatorMode === "manual";
  // Plan mode review state
  const [approvedPlanContent, setApprovedPlanContent] = useState<string | null>(
    null,
  );
  const [showPlanReview, setShowPlanReview] = useState(false);
  const planSubmittedRef = useRef(false);
  const planRejectedRef = useRef(false);
  const planApprovedPendingRunRef = useRef(false);
  const planGateBypassedOnResumeRef = useRef(false);

  const [pendingQuestions, setPendingQuestions] = useState<
    AskUserQuestion[] | null
  >(null);
  const pendingToolCallIdRef = useRef<string | null>(null);
  const operatorModeRef = useRef(operatorMode);
  useEffect(() => {
    operatorModeRef.current = operatorMode;
  }, [operatorMode]);
  const approvedPlanRef = useRef(approvedPlanContent);
  useEffect(() => {
    approvedPlanRef.current = approvedPlanContent;
  }, [approvedPlanContent]);

  // Subscribe to approval gate events
  useEffect(() => {
    const gate = approvalGateRef.current;

    const onApprovalNeeded = () => {
      setPendingApprovals(gate.getPendingApprovals());
      setStatus("waiting");
    };

    const onApprovalResolved = (event: {
      id: string;
      decision: string;
      approval: PendingApproval;
    }) => {
      const pending = gate.getPendingApprovals();
      setPendingApprovals(pending);
      if (event.decision === "approved") {
        setLastApprovedAction(deriveApprovedActionLabel(event.approval));
      }
      if (pending.length === 0) {
        setStatus("running");
      }
    };

    gate.on("approval-needed", onApprovalNeeded);
    gate.on("approval-resolved", onApprovalResolved);

    return () => {
      gate.off("approval-needed", onApprovalNeeded);
      gate.off("approval-resolved", onApprovalResolved);
    };
  }, []);

  const restoredReasoningSession = useRef<string | null>(null);
  const savedReasoning = session?.config?.modelReasoning;
  const restoredPreference =
    savedReasoning?.model === model.id
      ? getSavedReasoning(model.id, {
          customProviders: config.data.customProviders,
          modelReasoning: { [model.id]: savedReasoning.setting },
        })
      : undefined;
  // An auto-started resumed turn can precede the preference write completing.
  const reasoning =
    session && restoredReasoningSession.current !== session.id
      ? (restoredPreference ?? preferredReasoning)
      : preferredReasoning;
  useEffect(() => {
    if (!session || restoredReasoningSession.current === session.id) return;
    if (
      restoredPreference !== undefined &&
      restoredPreference !== preferredReasoning
    ) {
      setReasoning(restoredPreference);
    } else {
      restoredReasoningSession.current = session.id;
    }
  }, [session, restoredPreference, preferredReasoning, setReasoning]);

  // Load existing session or initialise operator state for a new one.
  // New sessions are created lazily by the agent on the first runAgent call.
  useEffect(() => {
    let cancelled = false;
    let mcpProvider: LocalMcpProvider | undefined;
    const adoptMcpProvider = (provider: LocalMcpProvider | undefined) => {
      if (cancelled) {
        void provider?.close();
        return;
      }
      mcpProvider = provider;
      connectorToolsRef.current = provider;
    };
    async function loadSession() {
      try {
        // A resume loads MCP from this launch's flags, like a new session.
        adoptMcpProvider(mcpServers.openForSession());
        if (sessionId) {
          const s = await sessions.get(sessionId);
          let manualForMcp = false;
          const resumedMode = (saved: OperatorMode) => {
            const mode = resumedOperatorMode(saved, mcpServers);
            manualForMcp = mode !== saved;
            return mode;
          };
          setSession(s);
          goalRef.current = readGoalFile(s.rootPath);
          const resumeAction = getOperatorResumeAction(goalRef.current, s);
          resumeGoalRef.current = resumeAction === "continue-goal";
          retiredSessionRef.current =
            resumeAction === "retired-workflow" ? s.id : null;
          setSessionCwd(s.rootPath);
          const settings = s.config?.operatorSettings;
          setDefaultV2Mode(
            resumeAction !== "retired-workflow" &&
              resolveOperatorDefaultV2Mode({
                resuming: true,
                savedSessionValue: settings?.defaultV2Mode,
                taskDriven: s.config?.taskDriven,
              }),
          );
          setFindingPolicy(
            resumeAction === "retired-workflow"
              ? "native"
              : (settings?.findingPolicy ?? "native"),
          );
          const hasState = sessions.hasOperatorState(s);
          if (hasState) {
            const savedState = await sessions.loadOperatorState(sessionId);
            if (savedState) {
              const restoredMode = resumedMode(
                (savedState.mode as OperatorMode) || "manual",
              );
              setOperatorMode(restoredMode);
              setOperatorState((prev) => ({
                ...prev,
                mode: restoredMode,
                requireApproval: restoredMode === "manual",
                currentStage:
                  (savedState.currentStage as OperatorSessionState["currentStage"]) ||
                  prev.currentStage,
              }));
              approvalGateRef.current.updateConfig({
                requireApproval: restoredMode === "manual",
              });

              if (
                Array.isArray(savedState.messages) &&
                savedState.messages.length > 0
              ) {
                const modelMsgs = savedState.messages;

                conversationRef.current = prepareConversationMessages(
                  modelMsgs,
                  {
                    preserveHistory: s.config?.operatorSettings?.defaultV2Mode,
                    resume: true,
                  },
                );

                const uiMsgs = convertModelMessagesToUI(modelMsgs).filter(
                  (m: UIMessage) =>
                    !(
                      m.role === "user" &&
                      typeof m.content === "string" &&
                      isGoalControlMessage(m.content)
                    ),
                );
                setMessages(
                  uiMsgs.map((m: UIMessage) => ({
                    role: m.role,
                    content: m.content,
                    createdAt: m.createdAt,
                    toolCallId: m.toolCallId,
                    toolName: m.toolName,
                    args: m.args,
                    result: m.result,
                    status: m.status,
                  })),
                );
              }

              // Restore subagent sessions from disk so Ctrl+A shows history
              try {
                const restored = loadSubagentSessionsFromDisk(s.rootPath);
                if (restored.size > 0) {
                  subagentStore.setState(restored);
                }
              } catch {
                // Best-effort — subagent files may not exist
              }

              const planContent = readPlan(s.rootPath);
              if (planContent) {
                if (restoredMode !== "plan") {
                  setApprovedPlanContent(planContent);
                } else {
                  planGateBypassedOnResumeRef.current = true;
                }
              }
            }
          } else if (s.config?.operatorSettings) {
            const settings = s.config.operatorSettings;
            const settingsMode = resumedMode(
              (settings.initialMode as OperatorMode) || "manual",
            );
            setOperatorMode(settingsMode);
            const requireApproval = settingsMode === "manual";
            const initialState = createInitialOperatorState(
              settingsMode,
              requireApproval,
            );
            setOperatorState(initialState);
            approvalGateRef.current.updateConfig({ requireApproval });
          }
          if (manualForMcp) {
            setMessages((prev) => [
              ...prev,
              {
                role: "system",
                content: MANUAL_FOR_MCP_NOTICE,
                createdAt: new Date(),
              },
            ]);
          }
          if (resumeAction === "retired-workflow") {
            setMessages((prev) => [
              ...prev,
              {
                role: "system",
                content:
                  "This session used a retired workflow. Check the operator mode before sending a message to continue.",
                createdAt: new Date(),
              },
            ]);
          }
        } else {
          // New session — just set up operator config; the agent creates the
          // session on the first runAgent call.
          const newMode = initialConfig?.operatorMode ?? "manual";
          setOperatorMode(newMode);
          const requireApproval = newMode === "manual";
          const state = createInitialOperatorState(newMode, requireApproval);
          setOperatorState(state);
          approvalGateRef.current.updateConfig({ requireApproval });
        }
      } catch (e) {
        setError(e instanceof Error ? e.message : "Failed to load session");
      } finally {
        setLoading(false);
      }
    }
    loadSession();
    return () => {
      cancelled = true;
      if (connectorToolsRef.current === mcpProvider) {
        connectorToolsRef.current = undefined;
      }
      void mcpProvider?.close();
    };
  }, [
    mcpServers,
    sessionId,
    subagentStore.setState,
    initialConfig?.operatorMode,
    setSessionCwd,
    setMessages,
  ]);

  useEffect(() => {
    return () => setSessionCwd(null);
  }, [setSessionCwd]);

  // Auto-focus the input when the operator dashboard finishes loading
  useEffect(() => {
    if (!loading) {
      refocusPromptIfNoActiveEditor();
    }
  }, [loading, refocusPromptIfNoActiveEditor]);

  useEffect(() => {
    if (sessionId === undefined) usageStore.beginNewSession();
  }, [sessionId, usageStore]);

  useEffect(() => {
    // Enter the resumed session in the usage store: seeds its totals from
    // persisted metrics when first tracked, and never resets live totals on
    // re-entry (another run in the same session accumulates). Brand-new
    // sessions enter via onSessionReady once the session is minted, carrying
    // the provisional bucket with them.
    if (!session || !sessionId) return;

    const metrics = readExecutionMetrics(session.rootPath);
    usageStore.enterSession(session.id, {
      ...(metrics?.tokenUsage ? { tokenUsage: metrics.tokenUsage } : {}),
      ...(metrics?.contextUsage ? { contextUsage: metrics.contextUsage } : {}),
    });
  }, [session, sessionId, usageStore]);

  // The unmount cleanup closes over redaction state once, so it reads the
  // latest value through a ref.
  const obfuscateRef = useRef(obfuscateEnabled);
  obfuscateRef.current = obfuscateEnabled;

  const herdrSessionId = session?.id ?? sessionId ?? null;
  const herdrApprovalCount = pendingApprovals.length;
  const herdrHasQuestions = pendingQuestions !== null;

  // One report per lifecycle change; primitive deps keep streaming renders
  // (text deltas, tool args) from re-sending.
  useEffect(() => {
    herdr.report(
      buildHerdrSnapshot({
        status,
        loading,
        pendingApprovalCount: herdrApprovalCount,
        hasPendingQuestions: herdrHasQuestions,
        planReviewPending: showPlanReview,
        sessionId: herdrSessionId,
        modelId: model.id,
        obfuscateEnabled,
        launchArgs: mcpLaunchArgs,
      }),
    );
  }, [
    herdr,
    status,
    loading,
    herdrApprovalCount,
    herdrHasQuestions,
    showPlanReview,
    herdrSessionId,
    model.id,
    obfuscateEnabled,
    mcpLaunchArgs,
  ]);

  // Leaving the dashboard returns the user to home: reset the resume argv
  // instead of releasing — the process still owns the pane.
  useEffect(() => {
    return () => {
      herdr.report(buildHomeHerdrReport(obfuscateRef.current, mcpLaunchArgs));
    };
  }, [herdr, mcpLaunchArgs]);

  // ---------------------------------------------------------------------------
  // Display event adapter — root display projections (partial text, tool-arg
  // deltas, throttled command output) behind the run-event binding. React
  // setters stay behind the narrow sink.
  // ---------------------------------------------------------------------------

  // The session id the CURRENT run belongs to. Usage events route here (not
  // to whichever session is active) so late stragglers from a finishing run
  // never leak into a different session's totals.
  const runSessionIdRef = useRef<string | null>(null);

  const displayEvents = useMemo(
    () =>
      createDisplayEventHandlers({
        updateMessages: setMessages,
        setThinking,
        setError,
      }),
    [setThinking, setMessages],
  );

  useEffect(() => {
    return () => {
      // Invalidate ingress before disposal so late events cannot rearm UI timers.
      generationRef.current++;
      displayEvents.dispose();
      setThinking(false);
      setIsExecuting(false);
    };
  }, [displayEvents, setThinking, setIsExecuting]);

  // ---------------------------------------------------------------------------
  // Run event projections — subagent routing, questions interception, and
  // workflow phases layered over the display projections. Component state
  // changes stay behind the injected callbacks.
  // ---------------------------------------------------------------------------

  const updateWorkflowData = useCallback(
    (updater: (wd: WorkflowData) => WorkflowData) => {
      setMessages((prev) => updateWorkflowDataMessage(prev, updater));
    },
    [setMessages],
  );

  const runEventProjections = useMemo(
    () =>
      createRunEventProjections({
        onModelLoading: (event) => {
          setModelLoading(event.status === "loading" ? event : null);
          if (
            event.status === "ready" &&
            event.firstTokenStartedAt != null &&
            event.elapsedMs >= 5000
          )
            toast(
              `Baseten returned its first token in ${Math.round(event.elapsedMs / 1000)}s`,
            );
        },
        display: displayEvents,
        subagents: subagentHelpers,
        updateWorkflowData,
        clearSubagentSessions: () => subagentStore.setState(new Map()),
        questions: {
          onAsked: (toolCallId, questions) => {
            pendingToolCallIdRef.current = toolCallId;
            setPendingQuestions(questions);
          },
          onCleared: () => {
            pendingToolCallIdRef.current = null;
            setPendingQuestions(null);
          },
        },
        onRootToolCallStarted: () => {
          commandCancelledRef.current = false;
        },
        onPlanSubmitted: () => {
          planSubmittedRef.current = true;
          planGateBypassedOnResumeRef.current = false;
        },
      }),
    [toast, displayEvents, subagentHelpers, updateWorkflowData, subagentStore],
  );

  // ---------------------------------------------------------------------------
  // Approval handlers
  // ---------------------------------------------------------------------------

  const handleApprove = useCallback(() => {
    const pending = approvalGateRef.current.getPendingApprovals();
    if (pending.length > 0) {
      approvalGateRef.current.approve(pending[0].id);
    }
  }, []);

  const handleAutoApprove = useCallback(() => {
    // Switch to approvals-off mode
    setOperatorMode("auto");
    setOperatorState((prev) => ({
      ...prev,
      mode: "auto",
      requireApproval: false,
    }));
    approvalGateRef.current.updateConfig({ requireApproval: false });

    // Approve all currently pending
    const pending = approvalGateRef.current.getPendingApprovals();
    for (const p of pending) {
      approvalGateRef.current.approve(p.id);
    }
  }, []);

  // ---------------------------------------------------------------------------
  // Run agent
  // ---------------------------------------------------------------------------

  const goalHost = useCallback(
    (s: SessionInfo) =>
      createFileGoalHost({
        sessionRoot: s.rootPath,
        scheduleTurn: (next) => {
          void runAgentRef.current(next.message, { hidden: true });
          return "scheduled";
        },
        report: (goal) => {
          goalRef.current = goal;
          setMessages((prev) => [
            ...prev,
            {
              role: "system",
              content: goalStatusLine(goal),
              createdAt: new Date(),
            },
          ]);
        },
      }),
    [setMessages],
  );

  const runAgent = useCallback(
    async (prompt: string | null, opts: { hidden?: boolean } = {}) => {
      const retiredSession = retiredSessionRef.current;
      if (retiredSession && opts.hidden) return;
      const gen = ++generationRef.current;
      const sentNow: typeof sentNowRef.current = [];
      sentNowRef.current = sentNow;
      if (retiredSession) {
        try {
          const adopted = await sessions.adoptOperatorWorkflow(retiredSession);
          if (gen !== generationRef.current) return;
          retiredSessionRef.current = null;
          setSession(adopted);
        } catch (error) {
          setError(
            error instanceof Error
              ? error.message
              : "Could not update the session workflow",
          );
          return;
        }
      }
      displayEvents.finish();
      // Abort any previous run before starting a new one
      if (agentClientRef.current) {
        await agentClientRef.current.abort();
        agentClientRef.current = null;
      }

      await abortDrainRef.current;
      runSessionIdRef.current = sessionRef.current?.id ?? session?.id ?? null;

      setStatus("running");
      setModelLoading(null);
      setThinking(true);
      setIsExecuting(true);
      setError(null);
      displayEvents.resetPartialText();

      const agentClient = createOffensiveSecurityAgentClient();
      agentClientRef.current = agentClient;

      const prevMessages = conversationRef.current;

      let nextMessages: ModelMessage[];
      if (prompt !== null) {
        if (!opts.hidden)
          setMessages((prev) => [
            ...prev,
            { role: "user", content: prompt, createdAt: new Date() },
          ]);

        nextMessages = prepareConversationMessages(
          [
            ...conversationRef.current,
            {
              role: "user",
              content: prompt,
              ...(opts.hidden && defaultV2Mode
                ? { providerOptions: { apex: { goalContinuation: true } } }
                : {}),
            },
          ],
          { preserveHistory: defaultV2Mode },
        );
        conversationRef.current = nextMessages;

        if (!defaultV2Mode && sessionRef.current) {
          try {
            const mp = join(sessionRef.current.rootPath, "messages.json");
            writeFileSync(mp, JSON.stringify(nextMessages, null, 2));
          } catch {
            // Best-effort; onStepFinish persists later.
          }
        }
      } else {
        nextMessages = conversationRef.current;
      }

      // THE accounting path: every step (root via onStepFinish, subagents via
      // trace records) funnels through here exactly once. Routes into the
      // run's owning session; metrics write that session's snapshot.
      const recordTokenUsage = (
        inputTokens: number,
        outputTokens: number,
        cacheReadTokens = 0,
        cacheWriteTokens = 0,
      ) => {
        if (inputTokens > 0 || outputTokens > 0) markExecuted();
        const runSessionId = runSessionIdRef.current;
        usageStore.addSessionTokens(runSessionId, {
          inputTokens,
          outputTokens,
          cacheReadTokens,
          cacheWriteTokens,
        });
        const activeSession = sessionRef.current;
        if (activeSession) {
          try {
            const usage = usageStore.getSnapshot(activeSession.id);
            writeExecutionMetrics({
              sessionRootPath: activeSession.rootPath,
              tokenUsage: usage.tokenUsage,
              ...(usage.contextUsage
                ? { contextUsage: usage.contextUsage }
                : {}),
            });
          } catch {
            // Best effort: token metrics should not interrupt operator runs.
          }
        }
      };

      // Root steps also replace the context sample: the step's input is the
      // whole conversation as the model saw it, and the denominator comes
      // from the model this run actually used.
      const runModelId = model.id;
      const recordRootStepUsage = (event: {
        contextWindow?: number;
        usage?: {
          inputTokens?: number;
          outputTokens?: number;
          inputTokenDetails?: {
            cacheReadTokens?: number;
            cacheWriteTokens?: number;
          };
        };
        providerMetadata?: unknown;
      }) => {
        const stepUsage = normalizeStepUsage(event);
        if (stepUsage.inputTokens > 0 && event.contextWindow !== undefined) {
          usageStore.setRootContext(runSessionIdRef.current, {
            usedTokens: stepUsage.inputTokens,
            contextLimit: event.contextWindow,
            modelId: runModelId,
          });
        }
        recordTokenUsage(
          stepUsage.inputTokens,
          stepUsage.outputTokens,
          stepUsage.cacheReadTokens,
          stepUsage.cacheWriteTokens,
        );
      };

      let completedResearchStep = false;
      const onStepFinish = (event: {
        response?: { id?: string };
        contextWindow?: number;
        usage?: { inputTokens?: number; outputTokens?: number };
      }) => {
        if (
          event.response &&
          event.response.id !== "summarization" &&
          event.response.id !== "tool-repair"
        ) {
          completedResearchStep = true;
        }
        recordRootStepUsage(event);
      };

      const eventBus = new AgentEventBus();

      // W&B trace upload — buffer early records so none are lost for new sessions.
      // For resumed sessions, we attach before the agent starts.
      // For new sessions, onSessionReady fires mid-construction; we replay
      // any buffered records once the handler attaches.
      const runTrace = new RunTraceSession(eventBus, {
        isCurrent: () => gen === generationRef.current,
        recordTokenUsage,
      });

      const unbindRunEvents = bindOperatorRunEvents(eventBus, {
        isCurrent: () => gen === generationRef.current,
        handlers: runEventProjections.handlers,
      });

      const goalSession = sessionRef.current ?? session;
      if (goalSession) goalRef.current = readGoalFile(goalSession.rootPath);
      const activeGoal =
        goalsEnabled && goalRef.current?.status === "active"
          ? goalRef.current
          : null;

      const skillsCatalog = skillsRegistry.buildCatalog(agentMode) || undefined;

      const failed = failedV2Submission.current;
      const sessionId = sessionRef.current?.id ?? session?.id;
      const submission =
        agentMode !== "default-v2"
          ? undefined
          : failed &&
              failed.sessionId === sessionId &&
              failed.prompt === prompt &&
              pendingV2InputRef.current.length === 0
            ? failed
            : {
                prompt,
                submissionId: randomUUID(),
                newMessages:
                  prompt === null
                    ? pendingV2InputRef.current
                    : [
                        ...pendingV2InputRef.current,
                        { role: "user" as const, content: prompt },
                      ],
              };
      failedV2Submission.current = null;
      const commonInput = {
        prompt: prompt ?? "",
        model: model.id,
        ...(submission
          ? {
              submissionId: submission.submissionId,
              newMessages: submission.newMessages,
            }
          : { messages: nextMessages }),
        stopWhen: [
          stepCountIs(10000),
          hasToolCall(ASK_USER_QUESTIONS_TOOL_NAME),
          ...(activeGoal ? [goalStopCondition] : []),
        ],
        ...(activeGoal
          ? { extraTools: { [UPDATE_GOAL_TOOL_NAME]: createUpdateGoalTool() } }
          : {}),
        target: initialConfig?.target,
        activeTools: [
          ...(agentMode === "plan" ? PLAN_MODE_TOOL_NAMES : ALL_TOOL_NAMES),
          ...SKILL_TOOL_NAMES,
          ...(activeGoal ? [UPDATE_GOAL_TOOL_NAME] : []),
        ] as string[],
        mode: agentMode,
        harness:
          defaultV2Mode && agentMode === "plan"
            ? ("general" as const)
            : undefined,
        findingPolicy: activeFindingPolicy,
        authConfig: buildAuthConfig(config.data),
        approvalGate: approvalGateRef.current,
        ...(connectorToolsRef.current
          ? { connectorTools: connectorToolsRef.current }
          : {}),
        commandCancelHandle: cancelHandleRef.current,
        skillsRegistry,
        reasoning,
        surfaceIntegrationEnabled: config.data?.surfaceIntegrationEnabled,
        promptInjectionLibrarySource:
          initialConfig?.promptInjectionLibrarySource ??
          (route.data.type === "operator"
            ? route.data.initialSkill?.args?.library
            : undefined),
        onStepFinish,
        eventBus,
        onSessionReady: (s: SessionInfo) => {
          if (goalRef.current && goalRef.current.sessionId !== s.id) {
            goalRef.current = { ...goalRef.current, sessionId: s.id };
            writeGoalFile(s.rootPath, goalRef.current);
          }
          setSessionCwd(s.rootPath);
          sessionRef.current = s;
          setSession((prev) => prev ?? s);
          runSessionIdRef.current = s.id;
          usageStore.enterSession(s.id);
          runTrace.tryAttach(s);
        },
      };

      pendingV2InputRef.current = [];
      const wandbSession = session ?? sessionRef.current;
      if (wandbSession) {
        await runTrace.tryAttach(wandbSession);
      }

      try {
        let agentResult: RunAgentResult;

        const operatorPrompt = buildOperatorSystemPrompt(
          initialConfig?.target,
          operatorState,
          agentMode,
          {
            requireApproval,
            sandboxMode: !!initialConfig?.sandbox,
            skillsCatalog,
            planFilePath: sessionRef.current
              ? getPlanFilePath(sessionRef.current.rootPath)
              : undefined,
            existingPlanContent:
              agentMode === "plan" &&
              planRejectedRef.current &&
              sessionRef.current
                ? readPlan(sessionRef.current.rootPath)
                : null,
            approvedPlanContent:
              agentMode !== "plan" ? approvedPlanRef.current : null,
            taskDriven:
              session?.config?.taskDriven ?? initialConfig?.taskDriven,
            findingPolicy: activeFindingPolicy,
          },
        );
        const systemPrompt = activeGoal
          ? `${operatorPrompt}\n\n${goalPromptSection(activeGoal)}`
          : operatorPrompt;

        if (session) {
          agentResult = await agentClient.run({
            ...commonInput,
            system: systemPrompt,
            session,
          });
        } else {
          // First call — let the agent factory create the session
          const sessionConfig: SessionConfig = {
            sessionType: "web-app",
            mode: "operator",
            operatorSettings: {
              initialMode: operatorMode,
              requireApproval,
              enableSuggestions: true,
              defaultV2Mode,
              findingPolicy,
            },
            agentCwd: initialConfig?.sandbox ? undefined : process.cwd(),
            codebasePath:
              initialConfig?.sandbox || defaultV2Mode
                ? undefined
                : process.cwd(),
            taskDriven: initialConfig?.taskDriven,
            ...(initialConfig?.headers !== undefined
              ? { headers: { ...initialConfig.headers } }
              : {}),
            promptInjectionLibrarySource:
              initialConfig?.promptInjectionLibrarySource ??
              (route.data.type === "operator"
                ? route.data.initialSkill?.args?.library
                : undefined),
          };
          agentResult = await agentClient.run({
            ...commonInput,
            system: systemPrompt,
            sessionConfig,
            onNameGenerated: (name: string) => {
              pendingNameRef.current = name;
              setSession((prev) => (prev ? { ...prev, name } : prev));
            },
          });
          // Apply any AI-generated name that arrived while the stream was running
          const created = agentResult.session;
          if (pendingNameRef.current) {
            created.name = pendingNameRef.current;
            pendingNameRef.current = null;
          }
          setSession(created);
          setSessionCwd(created.rootPath);
        }

        // Sync conversationRef from the agent's persisted state.
        // messages.json is the single source of truth — after summarization
        // the agent discards stale history, so reading back avoids
        // re-accumulating old messages that would overflow the context.
        if (
          gen === generationRef.current &&
          defaultV2Mode &&
          agentResult.messages
        ) {
          conversationRef.current = agentResult.messages;
        } else if (gen === generationRef.current) {
          try {
            const rootPath = agentResult.session.rootPath;
            const mp = join(rootPath, "messages.json");
            if (existsSync(mp)) {
              const raw = JSON.parse(readFileSync(mp, "utf-8"));
              if (Array.isArray(raw) && raw.length > 0) {
                conversationRef.current = prepareConversationMessages(raw, {
                  preserveHistory: defaultV2Mode,
                  resume: true,
                });
              }
            }
          } catch {
            // Best effort — fall back to stream response
            try {
              const response = await agentResult.streamResult.response;
              if (response.messages) {
                conversationRef.current = prepareConversationMessages(
                  [...nextMessages, ...response.messages] as ModelMessage[],
                  { preserveHistory: defaultV2Mode },
                );
              }
            } catch {
              // conversation stays as-is
            }
          }
        }

        if (gen === generationRef.current && activeGoal) {
          const response = await agentResult.streamResult.response;
          goalNextRef.current = await settleGoalTurn(
            goalHost(agentResult.session),
            agentResult.session.id,
            turnFactsFromMessages(response.messages, {
              outcome: "completed",
              automatic: !!opts.hidden,
              heldCallCount:
                pendingToolCallIdRef.current || planSubmittedRef.current
                  ? 1
                  : 0,
            }),
          );
        }
      } catch (e) {
        if (gen !== generationRef.current) return;
        displayEvents.finish();
        if ((e as Error).name !== "AbortError") {
          if (submission)
            failedV2Submission.current = {
              ...submission,
              sessionId: sessionRef.current?.id ?? sessionId,
            };
          // Accepted v2 steps are already durable. A rejected first request can
          // roll back the optimistic user message before the next submission.
          const keepCheckpoint = defaultV2Mode && completedResearchStep;
          conversationRef.current =
            keepCheckpoint && sessionRef.current
              ? (readPreservedConversation(sessionRef.current.rootPath) ??
                nextMessages)
              : prevMessages;
          // Clear pending-questions state so the finally block doesn't set
          // status to "waiting" over a rolled-back conversation.
          pendingToolCallIdRef.current = null;
          setPendingQuestions(null);
          if (!defaultV2Mode && sessionRef.current) {
            try {
              const mp = join(sessionRef.current.rootPath, "messages.json");
              writeFileSync(mp, JSON.stringify(prevMessages, null, 2));
            } catch {
              // Best-effort rollback
            }
          }

          const errorMsg = e instanceof Error ? e.message : "Agent failed";
          setError(errorMsg);
          if (activeGoal && sessionRef.current) {
            await settleGoalTurn(
              goalHost(sessionRef.current),
              sessionRef.current.id,
              {
                outcome: "error",
                automatic: !!opts.hidden,
                toolCallCount: 0,
                heldCallCount: 0,
                updateCall: null,
                error: errorMsg,
              },
            );
          }
          setMessages((prev) => [
            ...markInFlightToolsErrored(prev, errorMsg),
            {
              role: "system",
              content: `Error: ${errorMsg}`,
              createdAt: new Date(),
            },
          ]);
        }
      } finally {
        // Detach run-event listeners on all paths (abort, error, success) —
        // post-run stragglers must not mutate display state.
        unbindRunEvents();
        if (gen === generationRef.current) displayEvents.finish();
        // Detach trace listeners and flush the uploader on all paths
        // (abort, error, success).
        await runTrace.cleanupRun();
        const unread = await unreadSendNow(sentNow);
        if (gen === generationRef.current && unread.length) {
          // The turn ended before reading them, so they go back to the front of the queue.
          setMessages((prev) =>
            prev.filter((m) => !unread.some((u) => u.shown === m)),
          );
          const restored = [
            ...unread.map((u) => createQueuedMessage(u.text)),
            ...queuedMessagesRef.current,
          ];
          queuedMessagesRef.current = restored;
          setQueuedMessages(restored);
        }
        if (gen === generationRef.current) {
          setModelLoading(null);
          setStatus(pendingToolCallIdRef.current ? "waiting" : "idle");
          setThinking(false);
          setIsExecuting(false);
          agentClientRef.current = null;

          // Show plan review after the full response is rendered
          if (planSubmittedRef.current) {
            planSubmittedRef.current = false;
            setShowPlanReview(true);
          }

          // Last, so the next run's status writes win. Queued operator messages take the turn instead.
          const goalNext = goalNextRef.current;
          goalNextRef.current = null;
          const goalNextSession = sessionRef.current;
          if (
            goalNext &&
            goalNextSession &&
            queuedMessagesRef.current.length === 0
          ) {
            void scheduleGoalNext(
              goalHost(goalNextSession),
              goalNextSession.id,
              goalNext,
            );
          }
        }
      }
    },
    [
      session,
      model.id,
      config.data,
      operatorState,
      operatorMode,
      agentMode,
      displayEvents,
      runEventProjections,
      setMessages,
      setThinking,
      setIsExecuting,
      initialConfig?.sandbox,
      initialConfig?.taskDriven,
      initialConfig?.target,
      initialConfig?.headers,
      initialConfig?.promptInjectionLibrarySource,
      defaultV2Mode,
      findingPolicy,
      activeFindingPolicy,
      route.data,
      setSessionCwd,
      skillsRegistry.buildCatalog,
      requireApproval,
      skillsRegistry,
      reasoning,
      usageStore,
      markExecuted,
      goalHost,
      goalsEnabled,
    ],
  );

  const handleSubmit = useCallback(
    (value: string) => {
      const pending = approvalGateRef.current.getPendingApprovals();
      const result = resolveSubmit(value, status, pending.length > 0);

      if (result.denyPending) {
        for (const p of pending) {
          approvalGateRef.current.deny(p.id);
        }
      }

      if (result.action === "blocked" && value.trim()) {
        const client = defaultV2Mode ? agentClientRef.current : null;
        if (client) {
          const gen = generationRef.current;
          const text = value.trim();
          setInputValue("");
          void client.steer({ expectedTurnId: client.turnId, text }).then(
            (receipt) => {
              if (generationRef.current !== gen) return;
              if (receipt.accepted) {
                setMessages((prev) => [
                  ...prev,
                  { role: "user", content: text, createdAt: new Date() },
                ]);
              } else {
                setQueuedMessages((prev) => [
                  ...prev,
                  createQueuedMessage(text),
                ]);
              }
            },
            (error: unknown) => {
              if (generationRef.current !== gen) return;
              setInputValue((current) => current || text);
              setError(
                error instanceof Error
                  ? error.message
                  : "Could not save steering input",
              );
            },
          );
          return;
        }
        setQueuedMessages((prev) => [
          ...prev,
          createQueuedMessage(value.trim()),
        ]);
        setInputValue("");
        return;
      }

      if (result.action !== "run" || !result.prompt) return;

      setInputValue("");
      runAgent(result.prompt);
    },
    [status, runAgent, defaultV2Mode, setMessages],
  );

  // Auto-send initial message once loading completes.
  // For new sessions, `session` is null until the first runAgent call creates
  // it via the agent factory, so we intentionally don't gate on `session`.
  const initialMessageSentRef = useRef(false);
  const runAgentRef = useRef(runAgent);
  runAgentRef.current = runAgent;
  useEffect(() => {
    if (!loading && initialMessage && !initialMessageSentRef.current) {
      initialMessageSentRef.current = true;
      runAgentRef.current(initialMessage);
    }
  }, [loading, initialMessage]);

  // Auto-submit initial skill once loading completes.
  // When the dashboard mounts with route.initialSkill set (e.g. from the
  // /threat-model command), load the skill content and send it to the agent
  // just as if the user had typed /<skill-slug>.
  const initialSkillSentRef = useRef(false);
  useEffect(() => {
    if (loading || initialSkillSentRef.current) return;
    const routeData = route.data;
    if (routeData.type !== "operator" || !routeData.initialSkill) return;

    initialSkillSentRef.current = true;
    const { slug, args } = routeData.initialSkill;

    (async () => {
      try {
        const { content } = await skillsRegistry.readSkillContent(
          slug,
          agentMode,
        );

        let fullContent: string;
        if (slug === "threat-model" && agentMode !== "default-v2") {
          const outputPath = args?.output || "threat-model.md";
          const resolvedPath = isAbsolute(outputPath)
            ? outputPath
            : resolve(process.cwd(), outputPath);
          const basePrompt = buildThreatModelPrompt({
            outputPath: resolvedPath,
            codebasePath: process.cwd(),
            skillContent: content,
          });
          fullContent = `${basePrompt}

# Interactive Threat Model — Operator Workflow

You're running inside the Apex TUI with a human operator at the keyboard. Before generating the final threat model, follow this three-phase sequence:

## 1. Initial recon (≈10–20 tool calls)
Spend a small budget orienting yourself on the codebase before asking anything:
- List the repo root and any \`infra/\`, \`Dockerfile\`, \`docker-compose*\` files
- Read manifests (\`package.json\`, \`go.mod\`, \`Cargo.toml\`, \`requirements.txt\`, \`pom.xml\`, etc.)
- Skim auth modules and the primary API/route entry points
- Note the framework, deployment style, and any obvious external integrations

The point is to know enough to ask **grounded** questions — option labels in your batch should reference things you actually saw in the code, not generic templates.

## 2. Ask the operator for context
Once you have a baseline understanding, call \`ask_user_questions\` ONCE with 2–4 grounded questions covering the gaps your recon couldn't resolve. Prioritize:
- Deployment topology / runtime that the code didn't make obvious
- Sensitive data classification (PII, PCI, secrets, customer data)
- User / actor types and how they authenticate
- Trust boundaries (where untrusted input enters)
- Known security concerns or prior incidents the operator wants emphasized

Each option label MUST cite something concrete you observed (e.g. "AWS ECS Fargate (inferred from \`infra/ecs.ts\`)" — not "AWS deployment"). Skip categories that the recon already answered conclusively.

## 3. Continue with the threat model
After the operator submits answers (or skips), incorporate their input into the analysis and generate the threat model per the skill instructions above. The answers ARE part of the threat-model context — surface them where relevant in the output (e.g. data-sensitivity classifications inform the impact rating; user types inform the actor model).

If the operator skips the question batch, proceed with the recon-only context and do your best.

This three-phase flow is specific to the TUI \`/threat-model\` command. The same skill in headless / autonomous contexts skips phases 1–2 entirely (no \`ask_user_questions\` tool available there) and relies on the operator's prior context.`;
        } else if (slug === "pentest") {
          fullContent = buildPentestPrompt({
            target: args?.target || "",
            cwd: args?.cwd,
            authUrl: args?.["auth-url"],
            authUser: args?.["auth-user"],
            authPass: args?.["auth-pass"],
            authInstructions: args?.["auth-instructions"],
            hosts: args?.hosts?.split(",").filter(Boolean),
            ports: args?.ports?.split(",").filter(Boolean),
            strict: args?.strict === "true",
            prompt: args?.prompt,
            skillContent: content,
          });
        } else {
          const contextParts: string[] = [];
          if (args) {
            for (const [key, value] of Object.entries(args)) {
              const resolvedValue =
                key === "output" && !isAbsolute(value)
                  ? resolve(process.cwd(), value)
                  : value;
              contextParts.push(`${key}: ${resolvedValue}`);
            }
          }
          contextParts.push(`Working directory: ${process.cwd()}`);
          const runtimeContext = contextParts.join("\n");
          fullContent = `<skill name="${slug}">\n${runtimeContext}\n\n${content}\n</skill>`;
        }

        runAgentRef.current(fullContent);
      } catch {
        // Fallback: tell agent to load skill via tool
        runAgentRef.current(
          `Use the read_skill tool to load the "${slug}" skill and follow its instructions.`,
        );
      }
    })();
  }, [loading, route.data, skillsRegistry, agentMode]);

  // Re-arm a goal that was still active when the session was last closed.
  useEffect(() => {
    if (loading || !resumeGoalRef.current) return;
    resumeGoalRef.current = false;
    if (!goalsEnabled) return;
    runAgentRef.current(continuationMessage(), { hidden: true });
  }, [loading, goalsEnabled]);

  // Auto-send queued messages when agent becomes idle
  useEffect(() => {
    if (status !== "idle" || queuedMessages.length === 0) return;
    const queue = queuedMessagesRef.current;

    const next = queue[0].text;
    setStatus("running");
    setQueuedMessages((prev) => prev.slice(1));
    setSelectedQueueIndex(-1);
    runAgentRef.current(next);
  }, [status, queuedMessages.length]);

  // Auto-run agent after plan approval (waits for mode transition to render)
  useEffect(() => {
    if (!planApprovedPendingRunRef.current) return;
    if (operatorMode === "plan") return;
    planApprovedPendingRunRef.current = false;
    runAgentRef.current("Proceed with the approved plan.");
  }, [operatorMode]);

  const addSystemMessage = useCallback(
    (content: string) => {
      setMessages((prev) => [
        ...prev,
        { role: "system" as const, content, createdAt: new Date() },
      ]);
    },
    [setMessages],
  );

  const showModelPicker = useCallback(() => {
    executeCommand("/models");
  }, [executeCommand]);

  const handleHeadersSlash = useCallback(
    async (op: import("./logic").HeadersOp) => {
      const active = sessionRef.current;
      if (!active) {
        addSystemMessage("No active session — cannot manage headers yet.");
        return;
      }
      const current: Record<string, string> = {
        ...(active.config?.headers ?? {}),
      };

      const persist = async (next: Record<string, string>, message: string) => {
        const updated = await sessions.updateSessionHeaders(active.id, next);
        // Touch both ref and state — runAgent captures `session` in its
        // dep array, so a stale closure would skip the new headers.
        sessionRef.current = updated;
        setSession(updated);
        addSystemMessage(message);
      };

      switch (op.kind) {
        case "invalid": {
          addSystemMessage(`/headers: ${op.reason}`);
          return;
        }
        case "list": {
          const entries = Object.entries(current);
          if (entries.length === 0) {
            addSystemMessage("No session headers set.");
            return;
          }
          const lines = entries.map(
            ([name, value]) =>
              `${isSensitiveHeaderName(name) ? "* " : "  "}${name}: ${renderHeaderValue(name, value, op.showSecrets)}`,
          );
          addSystemMessage(
            `Session headers (${entries.length}):\n${lines.join("\n")}${op.showSecrets ? "" : "\nPass `/headers list --show` to reveal values."}`,
          );
          return;
        }
        case "add": {
          const parsed = parseHeaderLine(op.line);
          if (!parsed.ok) {
            addSystemMessage(
              `/headers add rejected:\n${formatParseError(parsed.error)}`,
            );
            return;
          }
          const canonical = Object.keys(current).find(
            (k) => k.toLowerCase() === parsed.value.name.toLowerCase(),
          );
          if (canonical && !op.allowOverwrite) {
            addSystemMessage(
              `Header "${canonical}" already set. Use \`/headers set\` to overwrite.`,
            );
            return;
          }
          if (canonical && canonical !== parsed.value.name) {
            delete current[canonical];
          }
          current[parsed.value.name] = parsed.value.value;
          await persist(
            current,
            `Header ${parsed.value.name} updated (value redacted).`,
          );
          return;
        }
        case "remove": {
          const canonical = Object.keys(current).find(
            (k) => k.toLowerCase() === op.name.toLowerCase(),
          );
          if (!canonical) {
            addSystemMessage(`No header named "${op.name}".`);
            return;
          }
          delete current[canonical];
          await persist(current, `Header ${canonical} removed.`);
          return;
        }
        case "clear": {
          if (Object.keys(current).length === 0) {
            addSystemMessage("Headers already empty.");
            return;
          }
          await persist({}, "All session headers cleared.");
          return;
        }
      }
    },
    [addSystemMessage],
  );

  const handleCommandExecute = useCallback(
    async (command: string) => {
      const action = routeCommand(command, resolveSkillContent);

      switch (action.type) {
        case "show-models":
          showModelPicker();
          return;
        case "goal": {
          const { op } = action;
          if (!goalsEnabled) {
            addSystemMessage(
              "Goals are turned off. Set goalsEnabled to true in ~/.pensar/config.json to use /goal.",
            );
            return;
          }
          const goalSession = sessionRef.current ?? session;
          const current = goalSession
            ? readGoalFile(goalSession.rootPath)
            : goalRef.current;
          if (op.kind === "invalid") {
            addSystemMessage(`/goal: ${op.reason}`);
            return;
          }
          if (op.kind === "status") {
            addSystemMessage(
              current
                ? goalStatusLine(current)
                : "No goal set. Use /goal <objective> [--rounds N].",
            );
            return;
          }
          if (op.kind === "clear") {
            if (current?.status !== "active") {
              addSystemMessage("No active goal.");
              return;
            }
            const ended = endGoal(
              current,
              "cancelled",
              "ended_by_operator",
              null,
            );
            if (goalSession) writeGoalFile(goalSession.rootPath, ended);
            goalRef.current = ended;
            addSystemMessage(goalStatusLine(ended));
            return;
          }
          if (status === "running") {
            addSystemMessage(
              "Stop or wait for the current turn before setting a goal.",
            );
            return;
          }
          const parsed = newGoalSchema.safeParse(op);
          if (!parsed.success) {
            addSystemMessage(
              `/goal: --rounds must be a whole number from 1 to ${GOAL_LIMITS.maxRoundsCeiling}`,
            );
            return;
          }
          const goal = createGoal({
            ...parsed.data,
            sessionId: goalSession?.id ?? "pending",
          });
          if (goalSession) writeGoalFile(goalSession.rootPath, goal);
          goalRef.current = goal;
          addSystemMessage(goalStatusLine(goal));
          runAgentRef.current(kickoffMessage(goal));
          return;
        }
        case "run-skill": {
          if (action.autopilot) {
            setOperatorMode("auto");
            approvalGateRef.current.updateConfig({ requireApproval: false });
            setOperatorState((prev) => ({ ...prev, requireApproval: false }));
          }
          // Load the skill's full instructions and send them to the agent
          // so it can act on the skill directly without an extra tool call.
          try {
            const { content } = await skillsRegistry.readSkillContent(
              action.slug,
              agentMode,
            );
            let fullContent: string;
            if (action.slug === "threat-model" && agentMode !== "default-v2") {
              const resolvedPath = resolve(process.cwd(), "threat-model.md");
              fullContent = buildThreatModelPrompt({
                outputPath: resolvedPath,
                codebasePath: process.cwd(),
                skillContent: content,
              });
            } else {
              const runtimeContext = `Working directory: ${process.cwd()}`;
              fullContent = `<skill name="${action.slug}">\n${runtimeContext}\n\n${content}\n</skill>`;
            }
            handleSubmit(fullContent);
          } catch {
            // Fallback: tell the agent to load the skill via tool
            handleSubmit(
              `Use the read_skill tool to load the "${action.slug}" skill and follow its instructions.`,
            );
          }
          return;
        }
        case "open-session": {
          const rootPath = sessionRef.current?.rootPath;
          if (rootPath) {
            openFileInDefaultApp(rootPath);
          } else {
            addSystemMessage("No active session to open.");
          }
          return;
        }
        case "show-plan": {
          const planContent = sessionRef.current
            ? readPlan(sessionRef.current.rootPath)
            : null;
          addSystemMessage(
            planContent
              ? `## Current Plan\n\n${planContent}`
              : "No plan exists yet. Switch to plan mode (Shift+Tab) to create one.",
          );
          return;
        }
        case "headers": {
          await handleHeadersSlash(action.op);
          return;
        }
        case "execute-command":
          await executeCommand(action.command);
          return;
      }
    },
    [
      agentMode,
      resolveSkillContent,
      skillsRegistry,
      handleSubmit,
      executeCommand,
      showModelPicker,
      addSystemMessage,
      handleHeadersSlash,
      status,
      session,
      goalsEnabled,
    ],
  );

  const handleAbort = useCallback(() => {
    if (!agentClientRef.current) return;

    const action = resolveAbortAction(commandCancelledRef.current, () =>
      cancelHandleRef.current.cancel(),
    );

    if (action.type === "cancel-command") {
      commandCancelledRef.current = true;
      setMessages((prev) => [
        ...prev,
        {
          role: "system" as const,
          content:
            "Command cancelled — agent will continue with partial output.",
          createdAt: new Date(),
        },
      ]);
      return;
    }

    // Kill the agent
    generationRef.current++;
    displayEvents.finish();
    const recoveryMessages = displayMessagesRef.current;
    abortDrainRef.current = agentClientRef.current.abort();
    agentClientRef.current = null;
    commandCancelledRef.current = false;

    // Clear queued messages before setting idle to prevent auto-send
    setQueuedMessages([]);
    queuedMessagesRef.current = [];
    setSelectedQueueIndex(-1);

    // Deny pending approvals BEFORE resetting status.  denyAll() triggers
    // synchronous "approval-resolved" events whose handler calls
    // setStatus("running").  By calling denyAll() first, our setStatus("idle")
    // below is the last write in the React batch and wins.
    approvalGateRef.current.denyAll();

    setStatus("idle");
    setModelLoading(null);
    setThinking(false);
    setIsExecuting(false);

    setMessages((prev) => markInFlightToolsErrored(prev, "Interrupted"));

    // Mark any in-flight subagent tool messages as interrupted too
    subagentStore.setState(markSubagentsInterrupted);

    // Read back persisted messages so the next run has full context.
    // Use sessionRef (not the `session` state) so we see the session even
    // when it was just created via onSessionReady but React hasn't
    // re-rendered yet (e.g. aborting on the very first message).
    const activeSession = sessionRef.current;
    if (activeSession && !defaultV2Mode) {
      conversationRef.current = recoverAbortedTranscript({
        preserveHistory: activeSession.config?.operatorSettings?.defaultV2Mode,
        rootPath: activeSession.rootPath,
        conversation: conversationRef.current,
        partialText: displayEvents.getPartialText(),
        displayMessages: recoveryMessages,
      });
    }

    setMessages((prev) => {
      const updated = prev.map((m) =>
        isToolMessage(m) && (m.status === "pending" || m.status === "streaming")
          ? { ...m, status: "error" as const, result: "Cancelled by user" }
          : m,
      );
      return [
        ...updated,
        {
          role: "system" as const,
          content: "Agent stopped by user.",
          createdAt: new Date(),
        },
      ];
    });
  }, [
    setThinking,
    setIsExecuting,
    subagentStore.setState,
    displayEvents,
    setMessages,
    defaultV2Mode,
  ]);

  const resumeWithQuestionResult = useCallback(
    (result: AskUserQuestionsResult) => {
      const toolCallId = pendingToolCallIdRef.current;
      if (!toolCallId) return;

      if (agentMode === "default-v2") {
        pendingV2InputRef.current = [
          {
            role: "user",
            content: `Answers to ${toolCallId}: ${JSON.stringify(result)}`,
          },
        ];
        pendingToolCallIdRef.current = null;
        setPendingQuestions(null);
        runAgentRef.current(null);
        return;
      }

      // Bedrock Converse / Anthropic requires the { type: 'json', value }
      // wrapper around the answers payload.
      const updated = rewriteToolResultOutput(
        conversationRef.current,
        toolCallId,
        result as unknown as Record<string, unknown>,
      );

      conversationRef.current = updated;

      const activeSession = sessionRef.current;
      if (activeSession) {
        try {
          writeFileSync(
            join(activeSession.rootPath, "messages.json"),
            JSON.stringify(updated, null, 2),
          );
        } catch {
          // onStepFinish will overwrite shortly.
        }
      }

      pendingToolCallIdRef.current = null;
      setPendingQuestions(null);

      runAgentRef.current(null);
    },
    [agentMode],
  );

  const handleQuestionsSubmit = useCallback(
    (answers: AskUserQuestionAnswer[]) => {
      resumeWithQuestionResult({ answers, skipped: false });
    },
    [resumeWithQuestionResult],
  );

  const handleQuestionsSkip = useCallback(() => {
    resumeWithQuestionResult({ answers: [], skipped: true });
  }, [resumeWithQuestionResult]);

  // Complete a mode transition (shared by cycleMode and plan approval)
  const transitionToMode = useCallback((next: OperatorMode) => {
    approvalGateRef.current.updateConfig({
      requireApproval: next === "manual",
    });
    setOperatorState((s) => ({
      ...s,
      mode: next,
      requireApproval: next === "manual",
    }));
    setOperatorMode(next);

    // Persist mode so resumed sessions start in the correct mode
    const sid = sessionRef.current?.id;
    if (sid) {
      sessions
        .updateOperatorSettings(sid, { initialMode: next })
        .catch((e) => console.error("[operator] Failed to persist mode:", e));
    }
  }, []);

  // Cycle through operator modes: approvals-on → approvals-off → plan
  // Reads from refs to avoid stale closures — safe for rapid keypresses.
  const cycleMode = useCallback(() => {
    const current = operatorModeRef.current;
    const idx = OPERATOR_MODE_CYCLE.indexOf(current);
    const next = OPERATOR_MODE_CYCLE[(idx + 1) % OPERATOR_MODE_CYCLE.length];

    if (
      current === "plan" &&
      sessionRef.current &&
      hasPlan(sessionRef.current.rootPath) &&
      !approvedPlanRef.current &&
      !planGateBypassedOnResumeRef.current
    ) {
      setShowPlanReview(true);
      return;
    }

    if (next === "plan") {
      setApprovedPlanContent(null);
      planRejectedRef.current = false;
      planGateBypassedOnResumeRef.current = false;
    }

    transitionToMode(next);
  }, [transitionToMode]);

  // Keyboard shortcuts
  useKeyboard((key) => {
    const dialogOpen =
      stack.length > 0 || externalDialogOpen || !!pendingQuestions;
    // Queue navigation: handle before general shortcuts
    if (
      shouldHandleQueuedMessageKey(
        status,
        queuedMessages.length,
        inputValue,
        dialogOpen,
      )
    ) {
      if (key.name === "up") {
        key.preventDefault?.();
        setSelectedQueueIndex((prev) =>
          navigateUp(prev, queuedMessages.length),
        );
        return;
      }

      if (selectedQueueIndex >= 0) {
        if (key.name === "down") {
          key.preventDefault?.();
          setSelectedQueueIndex((prev) =>
            navigateDown(prev, queuedMessages.length),
          );
          return;
        }
        if (key.name === "backspace" || key.name === "delete") {
          key.preventDefault?.();
          const removeIdx = selectedQueueIndex;
          setQueuedMessages((prev) => prev.filter((_, i) => i !== removeIdx));
          setSelectedQueueIndex(() =>
            selectionAfterRemove(queuedMessages.length, removeIdx),
          );
          return;
        }
        if (key.name === "return") {
          key.preventDefault?.();
          const msg = queuedMessages[selectedQueueIndex].text;
          const removeIdx = selectedQueueIndex;
          setQueuedMessages((prev) => prev.filter((_, i) => i !== removeIdx));
          setSelectedQueueIndex(-1);

          const client = agentClientRef.current;
          const runSessionId = runSessionIdRef.current;
          const inbox = runSessionId ? inboxFor(runSessionId) : undefined;
          const id =
            client && inbox
              ? sendNow({ inbox, interrupt: client.interrupt }, msg)
              : undefined;
          if (id && inbox) {
            const shown: DisplayMessage = {
              role: "user",
              content: msg,
              createdAt: new Date(),
            };
            sentNowRef.current.push({ id, inbox, text: msg, shown });
            displayEvents.breakText();
            setMessages((prev) => [...prev, shown]);
            return;
          }

          displayEvents.finish();
          setMessages((prev) =>
            prev.map((m) =>
              isToolMessage(m) && m.status === "pending"
                ? { ...m, status: "error" as const, result: "Interrupted" }
                : m,
            ),
          );

          runAgentRef.current(msg);
          return;
        }
        if (key.raw === "e" || key.raw === "E") {
          key.preventDefault?.();
          const msg = queuedMessages[selectedQueueIndex].text;
          const removeIdx = selectedQueueIndex;
          setQueuedMessages((prev) => prev.filter((_, i) => i !== removeIdx));
          setInputValue(msg);
          setSelectedQueueIndex(-1);
          return;
        }
      }
    }

    if (showPlanReview && !inputValue.trim()) {
      if (key.name === "y" || key.raw === "Y") {
        key.preventDefault?.();
        const planContent = sessionRef.current
          ? readPlan(sessionRef.current.rootPath)
          : null;
        if (!planContent?.trim()) {
          setShowPlanReview(false);
          addSystemMessage("Plan file is missing or empty. Cannot approve.");
          return;
        }
        approvedPlanRef.current = planContent;
        planApprovedPendingRunRef.current = true;
        setApprovedPlanContent(planContent);
        setShowPlanReview(false);
        transitionToMode("manual");
        addSystemMessage("Plan approved. Executing plan.");
        return;
      }
      if (key.name === "n" || key.raw === "N") {
        key.preventDefault?.();
        planRejectedRef.current = true;
        setShowPlanReview(false);
        addSystemMessage(
          "Plan rejected. Refine the plan based on operator feedback.",
        );
        return;
      }
    }

    // Ctrl+C while questions are pending — abort without resuming the agent.
    // The agent client is null at this point (runAgent's finally block
    // already cleared it), so handleAbort() would early-return. Handle it
    // explicitly: overwrite the sentinel tool-result so the next run doesn't
    // see stale "questions answered" data, then dismiss the form and go idle.
    if (pendingQuestions && key.ctrl && key.name === "c") {
      key.preventDefault?.();
      const toolCallId = pendingToolCallIdRef.current;
      if (toolCallId && agentMode === "default-v2") {
        pendingV2InputRef.current = [
          {
            role: "user",
            content: `Questions ${toolCallId} cancelled by the user.`,
          },
        ];
      } else if (toolCallId) {
        conversationRef.current = rewriteToolResultOutput(
          conversationRef.current,
          toolCallId,
          {
            answers: [],
            skipped: true,
            aborted: true,
          } as unknown as Record<string, unknown>,
        );
        const activeSession = sessionRef.current;
        if (activeSession) {
          try {
            writeFileSync(
              join(activeSession.rootPath, "messages.json"),
              JSON.stringify(conversationRef.current, null, 2),
            );
          } catch {
            /* onStepFinish will overwrite shortly */
          }
        }
      }
      pendingToolCallIdRef.current = null;
      setPendingQuestions(null);
      setStatus("idle");
      addSystemMessage("Aborted — questions dismissed.");
      return;
    }

    // Treat the questions form as a dialog so that dashboard-level shortcuts
    // (Shift+Tab cycle-mode, etc.) don't fire while the form owns the keyboard.
    // Ctrl+A to open subagent dialog (skip if another dialog is open)
    if (
      key.ctrl &&
      key.name === "a" &&
      subagentCounts.total > 0 &&
      !dialogOpen
    ) {
      key.preventDefault?.();
      openSubagentDialog();
      return;
    }

    // Ctrl+I to open the screenshot stack (no-op if no screenshots yet)
    if (key.ctrl && key.name === "i" && !dialogOpen) {
      const screenshots = collectScreenshotPaths(displayMessagesRef.current);
      if (screenshots.length === 0) return;
      key.preventDefault?.();
      replaceDialog(
        <ScreenshotModal screenshots={screenshots} onClose={clearDialog} />,
        { bare: true, selfHandlesEscape: true },
      );
      return;
    }
    const action = resolveKeyboardShortcut(
      key,
      status,
      inputValue,
      pendingApprovals.length > 0,
      dialogOpen,
    );

    switch (action.type) {
      case "skip":
        return;
      case "ctrl-c-abort":
        key.preventDefault?.();
        handleAbort();
        return;
      case "ctrl-c-clear":
        key.preventDefault?.();
        setInputValue("");
        return;
      case "escape":
        route.navigate({ type: "base", path: "home" });
        return;
      case "toggle-verbose":
        setVerboseMode((v) => !v);
        return;
      case "toggle-expanded-logs":
        setExpandedLogs((e) => !e);
        return;
      case "cycle-mode":
        cycleMode();
        return;
      case "approve":
        handleApprove();
        return;
      case "auto-approve":
        handleAutoApprove();
        return;
    }
  });

  // Show plan review prompt when triggered.
  // Guard ref prevents duplicate injection (e.g., React StrictMode double-fire).
  const planReviewInjectedRef = useRef(false);
  useEffect(() => {
    if (!showPlanReview) {
      planReviewInjectedRef.current = false;
      return;
    }
    if (planReviewInjectedRef.current || !sessionRef.current) return;
    const planContent = readPlan(sessionRef.current.rootPath);
    if (!planContent) {
      setShowPlanReview(false);
      return;
    }
    planReviewInjectedRef.current = true;
    setMessages((prev) => [
      ...prev,
      {
        role: "system" as const,
        content: "",
        createdAt: new Date(),
        isPlanReview: true,
        planContent,
      },
    ]);
  }, [showPlanReview, setMessages]);

  // Loading state
  if (loading) {
    return (
      <box
        flexDirection="column"
        width="100%"
        height="100%"
        alignItems="center"
        justifyContent="center"
      >
        <text fg={colors.textMuted}>Loading session...</text>
      </box>
    );
  }

  if (!session && error) {
    return (
      <box
        flexDirection="column"
        width="100%"
        height="100%"
        alignItems="center"
        justifyContent="center"
        gap={1}
      >
        <text fg={colors.error}>Failed to load session</text>
        <text fg={colors.textMuted}>{error}</text>
        <text fg={colors.textMuted}>Press ESC to go back</text>
      </box>
    );
  }

  // Determine the current pending approval for the input area
  const currentPending =
    pendingApprovals.length > 0 ? pendingApprovals[0] : undefined;

  const showWelcomeLogo =
    welcomeLogoTop > 0 &&
    messageAreaSize.width >= WELCOME_LOGO_WIDTH + 8 &&
    messageAreaSize.height >= welcomeLogoTop + WELCOME_LOGO_HEIGHT + 2 &&
    messages.length === 0 &&
    inputValue.length === 0 &&
    status === "idle" &&
    !initialMessage &&
    !(route.data.type === "operator" && route.data.initialSkill) &&
    !error;

  return (
    <box
      flexDirection="column"
      width="100%"
      height="100%"
      flexGrow={1}
      overflow="hidden"
    >
      {/* Header bar */}
      <box
        flexDirection="row"
        justifyContent="space-between"
        paddingLeft={2}
        paddingRight={2}
        paddingTop={1}
        paddingBottom={1}
        flexShrink={0}
      >
        <box flexDirection="row" gap={2}>
          <text fg={colors.text}>{session?.name ?? "New Session"}</text>
          {defaultV2Mode && <text fg={colors.warning}>DEFAULT V2</text>}
          {activeFindingPolicy === "external" && (
            <text fg={colors.textMuted}>JUDGE OFF</text>
          )}
          {(session?.targets[0] || initialConfig?.target) && (
            <>
              <text fg={colors.textMuted}>•</text>
              <text fg={colors.textMuted}>
                {session?.targets[0] || initialConfig?.target || ""}
              </text>
            </>
          )}
        </box>
      </box>

      {/* Error banner */}
      {error && (
        <box paddingLeft={2} paddingRight={2} flexShrink={0}>
          <text fg={colors.error}>{error}</text>
        </box>
      )}

      {/* Message display */}
      <box
        flexGrow={1}
        flexShrink={1}
        minHeight={0}
        overflow="hidden"
        onSizeChange={handleMessageAreaSizeChange}
      >
        <MessageList
          messages={messages}
          modelLoading={modelLoading}
          isRunning={
            (status === "running" || status === "waiting") && !pendingQuestions
          }
          variant="operator"
          focused={true}
          verbose={verboseMode}
          expandedLogs={expandedLogs}
          pendingApprovals={pendingApprovals}
          lastApprovedAction={lastApprovedAction}
          onOperatorWelcomeHeightChange={setWelcomeLogoTop}
        />
        {showWelcomeLogo && <WelcomeLogo top={welcomeLogoTop} />}
      </box>

      <SubagentStatusBar
        counts={subagentCounts}
        agentMovedOn={
          messageCountAtSubagentDoneRef.current !== null &&
          messages.length > messageCountAtSubagentDoneRef.current
        }
        onOpen={openSubagentDialog}
      />

      {pendingQuestions ? (
        <QuestionsForm
          questions={pendingQuestions}
          onSubmit={handleQuestionsSubmit}
          onSkip={handleQuestionsSkip}
        />
      ) : (
        <>
          <QueuedMessages
            messages={queuedMessages}
            selectedIndex={selectedQueueIndex}
          />

          <InputArea
            value={inputValue}
            onChange={setInputValue}
            onSubmit={
              showPlanReview
                ? (value: string) => {
                    const trimmed = value.trim();
                    if (!trimmed) return;
                    planRejectedRef.current = true;
                    setShowPlanReview(false);
                    handleSubmit(trimmed);
                  }
                : handleSubmit
            }
            placeholder={
              showPlanReview
                ? "Type feedback to refine, or Y to approve, N to reject..."
                : status === "running"
                  ? defaultV2Mode
                    ? "Steer after current tools finish..."
                    : "Queue a follow-up message..."
                  : status === "waiting"
                    ? "Type to redirect agent, or Y/A to approve..."
                    : "Enter directive or / for commands & skills..."
            }
            focused={resolveInputFocused(
              status,
              stack.length,
              externalDialogOpen,
              selectedQueueIndex,
            )}
            status={status === "waiting" ? "running" : status}
            mode="operator"
            operatorMode={operatorMode}
            pendingApproval={currentPending}
            onApprove={handleApprove}
            onAutoApprove={handleAutoApprove}
            enableAutocomplete={true}
            autocompleteOptions={autocompleteOptions}
            commandOptionMap={commandOptionMap}
            commandNames={commandNames}
            autocompletePlacement="above"
            enableCommands={true}
            onCommandExecute={handleCommandExecute}
            highlightSlashCommands={true}
            disableHistoryNavigation={
              status === "running" && queuedMessages.length > 0
            }
          />
        </>
      )}
    </box>
  );
}
