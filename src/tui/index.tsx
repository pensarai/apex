import { createCliRenderer, FrameBufferRenderable, RGBA } from "@opentui/core";
import { createRoot, extend } from "@opentui/react";
import { useEffect, useState } from "react";
import { loadCliMcpConfig } from "../core/cli/mcp";
import { parseTuiArgs, type TuiOptions } from "../core/cli/tuiArgs";
import { config } from "../core/config";
import type { Config } from "../core/config/config";
import { checkForUpdate } from "../core/installation";
import { createHerdrReporter } from "../core/integrations/herdr";
import { routeLogsToErrorFile, writeErrorLog } from "../core/logger";
import {
  installObservabilityExitHandlers,
  startObservabilityRuntime,
} from "../core/observability/runtime";
import { hasAnyProviderConfigured } from "../core/providers";
import {
  getDefaultModelForConfig,
  getSavedModelForConfig,
} from "../core/providers/utils";
import { type SessionConfig, sessions } from "../core/session";
import { setupAutoCopy } from "./auto-copy";
import { createClipboardManager } from "./clipboard";
import { ChatApp } from "./components/chat";
import AdvancedSettings from "./components/commands/advanced-settings";
import AuthFlow from "./components/commands/auth-flow";
import CreditsFlow from "./components/commands/credits-flow";
import HelpDialog from "./components/commands/help-dialog";
import ModelsDisplay from "./components/commands/models-display";
import HITLWizard from "./components/commands/operator-wizard";
import ProviderManager from "./components/commands/provider-manager";
import SessionsDisplay from "./components/commands/sessions-display";
import ShortcutsDialog from "./components/commands/shortcuts-dialog";
import SkillsDialog from "./components/commands/skills-dialog";
import ThemePicker from "./components/commands/theme-picker";
import WebWizard from "./components/commands/web-wizard";
import { ErrorBoundary } from "./components/error-boundary";
import Footer from "./components/footer";
import { ModelPickerDialog } from "./components/model-picker";
import OperatorDashboard from "./components/operator-dashboard";
import { ResponsibleUseDisclosure } from "./components/responsible-use-disclosure";
import { createSwitch } from "./components/switch";
import { TerminalFocusHandler } from "./components/terminal-focus-handler";
import { ToastContainer } from "./components/toast";
import {
  buildConsoleOptions,
  ConsoleThemeSync,
  overlayThemeRef,
} from "./console-theme";
import { AgentProvider } from "./context/agent";
import { CommandProvider } from "./context/command";
import { ConfigProvider, useConfig } from "./context/config";
import { SessionMcpServersProvider } from "./context/connectors";
import { DialogProvider, useDialog } from "./context/dialog";
import { TerminalDimensionsProvider } from "./context/dimensions";
import { FocusProvider, useFocus } from "./context/focus";
import { HerdrProvider } from "./context/herdr";
import { InputProvider } from "./context/input";
import { KeybindingProvider } from "./context/keybinding";
import { ObfuscationProvider } from "./context/obfuscation";
import {
  type RoutePath,
  RouteProvider,
  useRoute,
  type WebCommandOptions,
} from "./context/route";
import { SessionProvider } from "./context/session";
import { ToastProvider, useToast } from "./context/toast";
import { installObfuscationTextPatch } from "./obfuscation/patch";
import { createSessionMcpServers } from "./session-mcp";
import { cleanupTerminalFocusMode } from "./terminal-focus";
import {
  type ColorMode,
  detectTerminalMode,
  getTheme,
  registerBuiltinThemes,
  resolveThemeColors,
  ThemeProvider,
  useTheme,
} from "./theme";

installObfuscationTextPatch();

extend({ frameBuffer: FrameBufferRenderable });
declare module "@opentui/react" {
  interface OpenTUIComponents {
    frameBuffer: typeof FrameBufferRenderable;
  }
}

extend({ frameBuffer: FrameBufferRenderable });
declare module "@opentui/react" {
  interface OpenTUIComponents {
    frameBuffer: typeof FrameBufferRenderable;
  }
}

interface AppProps {
  appConfig: Config;
  onExit: () => Promise<void>;
  initialSessionId?: string;
}

function App({ appConfig, onExit, initialSessionId }: AppProps) {
  const [focusIndex, setFocusIndex] = useState(0);
  const [cwd, setCwd] = useState(process.cwd());
  const [ctrlCPressTime, setCtrlCPressTime] = useState<number | null>(null);
  const [showExitWarning, setShowExitWarning] = useState(false);
  const [inputKey, setInputKey] = useState(0);
  const [showSessionsDialog, setShowSessionsDialog] = useState(false);
  const [showShortcutsDialog, setShowShortcutsDialog] = useState(false);
  const [showThemeDialog, setShowThemeDialog] = useState(false);
  const [showAdvancedDialog, setShowAdvancedDialog] = useState(false);
  const [showAuthDialog, setShowAuthDialog] = useState(false);
  const [showModelDialog, setShowModelDialog] = useState(false);
  const [showProvidersDialog, setShowProvidersDialog] = useState(false);
  const [showCreditsDialog, setShowCreditsDialog] = useState(false);
  const [showHelpDialog, setShowHelpDialog] = useState(false);
  const [showPentestDialog, setShowPentestDialog] = useState(false);
  const [showSkillsDialog, setShowSkillsDialog] = useState(false);
  const [pendingSkillSlug, setPendingSkillSlug] = useState<string | undefined>(
    undefined,
  );
  const [pendingPentestFlags, setPendingPentestFlags] = useState<
    WebCommandOptions | undefined
  >(undefined);

  const navigableItems = ["command-input"];

  return (
    <ConfigProvider config={appConfig}>
      <SessionProvider>
        <RouteProvider
          initialRoute={
            initialSessionId
              ? { type: "operator", sessionId: initialSessionId }
              : undefined
          }
        >
          <FocusProvider>
            <TerminalFocusHandler />
            <InputProvider>
              <DialogProvider>
                <AgentProvider>
                  <CommandProvider
                    onExit={onExit}
                    onOpenSessionsDialog={() => setShowSessionsDialog(true)}
                    onOpenThemeDialog={() => setShowThemeDialog(true)}
                    onOpenAdvancedDialog={() => setShowAdvancedDialog(true)}
                    onOpenModelDialog={() => setShowModelDialog(true)}
                    onOpenProvidersDialog={() => setShowProvidersDialog(true)}
                    onOpenCreditsDialog={() => setShowCreditsDialog(true)}
                    onOpenHelpDialog={() => setShowHelpDialog(true)}
                    onOpenAuthDialog={() => setShowAuthDialog(true)}
                    onOpenPentestDialog={(flags) => {
                      setPendingPentestFlags(flags);
                      setShowPentestDialog(true);
                    }}
                    onOpenSkillsDialog={(slug) => {
                      setPendingSkillSlug(slug);
                      setShowSkillsDialog(true);
                    }}
                  >
                    <KeybindingProvider
                      deps={{
                        ctrlCPressTime,
                        setCtrlCPressTime,
                        setShowExitWarning,
                        setInputKey,
                        setShowSessionsDialog,
                        setShowShortcutsDialog,
                        setFocusIndex,
                        navigableItems,
                        onExit,
                      }}
                    >
                      <AppContent
                        focusIndex={focusIndex}
                        showSessionsDialog={showSessionsDialog}
                        setShowSessionsDialog={setShowSessionsDialog}
                        showShortcutsDialog={showShortcutsDialog}
                        setShowShortcutsDialog={setShowShortcutsDialog}
                        showThemeDialog={showThemeDialog}
                        setShowThemeDialog={setShowThemeDialog}
                        showAdvancedDialog={showAdvancedDialog}
                        setShowAdvancedDialog={setShowAdvancedDialog}
                        showModelDialog={showModelDialog}
                        setShowModelDialog={setShowModelDialog}
                        showProvidersDialog={showProvidersDialog}
                        setShowProvidersDialog={setShowProvidersDialog}
                        showCreditsDialog={showCreditsDialog}
                        setShowCreditsDialog={setShowCreditsDialog}
                        showHelpDialog={showHelpDialog}
                        setShowHelpDialog={setShowHelpDialog}
                        showAuthDialog={showAuthDialog}
                        setShowAuthDialog={setShowAuthDialog}
                        showPentestDialog={showPentestDialog}
                        setShowPentestDialog={setShowPentestDialog}
                        showSkillsDialog={showSkillsDialog}
                        setShowSkillsDialog={setShowSkillsDialog}
                        pendingSkillSlug={pendingSkillSlug}
                        setPendingSkillSlug={setPendingSkillSlug}
                        pendingPentestFlags={pendingPentestFlags}
                        setPendingPentestFlags={setPendingPentestFlags}
                        cwd={cwd}
                        setCtrlCPressTime={setCtrlCPressTime}
                        showExitWarning={showExitWarning}
                        setShowExitWarning={setShowExitWarning}
                        inputKey={inputKey}
                        setInputKey={setInputKey}
                      />
                    </KeybindingProvider>
                  </CommandProvider>
                </AgentProvider>
              </DialogProvider>
            </InputProvider>
          </FocusProvider>
        </RouteProvider>
      </SessionProvider>
    </ConfigProvider>
  );
}

function AppContent({
  focusIndex,
  showSessionsDialog,
  setShowSessionsDialog,
  showShortcutsDialog,
  setShowShortcutsDialog,
  showThemeDialog,
  setShowThemeDialog,
  showAdvancedDialog,
  setShowAdvancedDialog,
  showModelDialog,
  setShowModelDialog,
  showProvidersDialog,
  setShowProvidersDialog,
  showCreditsDialog,
  setShowCreditsDialog,
  showHelpDialog,
  setShowHelpDialog,
  showAuthDialog,
  setShowAuthDialog,
  showPentestDialog,
  setShowPentestDialog,
  showSkillsDialog,
  setShowSkillsDialog,
  pendingSkillSlug,
  setPendingSkillSlug,
  pendingPentestFlags,
  setPendingPentestFlags,
  cwd,
  setCtrlCPressTime,
  showExitWarning,
  setShowExitWarning,
  inputKey,
  setInputKey,
}: {
  focusIndex: number;
  showSessionsDialog: boolean;
  setShowSessionsDialog: (show: boolean) => void;
  showShortcutsDialog: boolean;
  setShowShortcutsDialog: (show: boolean) => void;
  showThemeDialog: boolean;
  setShowThemeDialog: (show: boolean) => void;
  showAdvancedDialog: boolean;
  setShowAdvancedDialog: (show: boolean) => void;
  showModelDialog: boolean;
  setShowModelDialog: (show: boolean) => void;
  showProvidersDialog: boolean;
  setShowProvidersDialog: (show: boolean) => void;
  showCreditsDialog: boolean;
  setShowCreditsDialog: (show: boolean) => void;
  showHelpDialog: boolean;
  setShowHelpDialog: (show: boolean) => void;
  showAuthDialog: boolean;
  setShowAuthDialog: (show: boolean) => void;
  showPentestDialog: boolean;
  setShowPentestDialog: (show: boolean) => void;
  showSkillsDialog: boolean;
  setShowSkillsDialog: (show: boolean) => void;
  pendingSkillSlug: string | undefined;
  setPendingSkillSlug: (slug: string | undefined) => void;
  pendingPentestFlags: WebCommandOptions | undefined;
  setPendingPentestFlags: (flags: WebCommandOptions | undefined) => void;
  cwd: string;
  setCtrlCPressTime: (time: number | null) => void;
  showExitWarning: boolean;
  setShowExitWarning: (show: boolean) => void;
  inputKey: number;
  setInputKey: (fn: (prev: number) => number) => void;
}) {
  const route = useRoute();
  const config = useConfig();
  const { colors } = useTheme();
  const { toast } = useToast();

  const { refocusPrompt } = useFocus();
  const { setExternalDialogOpen } = useDialog();
  const [returnToCredits, setReturnToCredits] = useState(false);

  // biome-ignore lint/correctness/useExhaustiveDependencies: intentional mount-only effect — runs once on startup to check for updates and warn about expired auth tokens. Re-running on every config change would duplicate toasts.
  useEffect(() => {
    checkForUpdate().then(
      ({ updateAvailable, currentVersion, latestVersion }) => {
        if (!updateAvailable) return;
        toast(
          `Update available: v${currentVersion} → v${latestVersion}. Run: pensar upgrade`,
          "warn",
          8000,
        );
      },
    );

    // Check if auth token needs refresh
    const checkAuthToken = async () => {
      const { isTokenExpired, isConnected } = await import("../core/auth");
      // Only show toast if access token is expired AND there's no recovery path.
      // ensureValidToken() can recover via refresh token OR fall back to pensarAPIKey,
      // so we only warn when both are unavailable.
      if (
        isConnected(config.data) &&
        config.data.accessToken &&
        isTokenExpired(config.data.accessToken, 60) &&
        !config.data.refreshToken &&
        !config.data.pensarAPIKey
      ) {
        toast(
          "Your Pensar Console session has expired. Run /login to refresh.",
          "warn",
          8000,
        );
      }
    };
    checkAuthToken();
  }, []);

  useEffect(() => {
    if (route.data.type !== "base") return;

    if (
      !config.data.responsibleUseAccepted &&
      route.data.path !== "disclosure"
    ) {
      route.navigate({ type: "base", path: "disclosure" });
    } else if (
      config.data.responsibleUseAccepted &&
      config.data.ollama?.models.length &&
      (route.data.path === "auth" || route.data.path === "providers")
    ) {
      route.navigate({ type: "base", path: "home" });
    } else if (
      config.data.responsibleUseAccepted &&
      !hasAnyProviderConfigured(config.data) &&
      route.data.path !== "auth" &&
      route.data.path !== "providers" &&
      route.data.path !== "disclosure"
    ) {
      route.navigate({ type: "base", path: "auth" });
    }
  }, [config.data, route.data, route.navigate]);

  // Track external dialog state so operator input unfocuses while a dialog overlay is open
  const anyExternalDialog =
    showThemeDialog ||
    showAdvancedDialog ||
    showModelDialog ||
    showProvidersDialog ||
    showCreditsDialog ||
    showHelpDialog ||
    showAuthDialog ||
    showPentestDialog ||
    showSkillsDialog;

  useEffect(() => {
    if (anyExternalDialog) {
      setExternalDialogOpen(true);
    } else {
      const timer = setTimeout(() => setExternalDialogOpen(false), 0);
      return () => clearTimeout(timer);
    }
  }, [anyExternalDialog, setExternalDialogOpen]);

  // Auto-clear the exit warning after 1 second
  useEffect(() => {
    if (showExitWarning) {
      const timer = setTimeout(() => {
        setShowExitWarning(false);
        setCtrlCPressTime(null);
      }, 1000);
      return () => clearTimeout(timer);
    }
  }, [showExitWarning, setShowExitWarning, setCtrlCPressTime]);

  const handleCloseSessionsDialog = () => {
    setShowSessionsDialog(false);
    setInputKey((prev) => prev + 1);
    refocusPrompt();
  };

  const handleCloseShortcutsDialog = () => {
    setShowShortcutsDialog(false);
    setInputKey((prev) => prev + 1);
    refocusPrompt();
  };

  const handleCloseThemeDialog = () => {
    setShowThemeDialog(false);
    setInputKey((prev) => prev + 1);
    refocusPrompt();
  };

  const handleCloseAdvancedDialog = () => {
    setShowAdvancedDialog(false);
    setInputKey((prev) => prev + 1);
    refocusPrompt();
  };

  const handleCloseModelDialog = () => {
    setShowModelDialog(false);
    setInputKey((prev) => prev + 1);
    refocusPrompt();
  };

  const handleCloseProvidersDialog = () => {
    setShowProvidersDialog(false);
    setInputKey((prev) => prev + 1);
    refocusPrompt();
  };

  const handleCloseCreditsDialog = () => {
    setShowCreditsDialog(false);
    setInputKey((prev) => prev + 1);
    refocusPrompt();
  };

  const handleCloseHelpDialog = () => {
    setShowHelpDialog(false);
    setTimeout(() => {
      setExternalDialogOpen(false);
    }, 0);
    setInputKey((prev) => prev + 1);
    refocusPrompt();
  };

  const handleCloseAuthDialog = () => {
    setShowAuthDialog(false);
    if (returnToCredits) {
      setReturnToCredits(false);
      setShowCreditsDialog(true);
    } else {
      setInputKey((prev) => prev + 1);
      refocusPrompt();
    }
  };

  const handleCloseSkillsDialog = () => {
    setShowSkillsDialog(false);
    setPendingSkillSlug(undefined);
    setInputKey((prev) => prev + 1);
    refocusPrompt();
  };

  const handleClosePentestDialog = () => {
    setShowPentestDialog(false);
    setPendingPentestFlags(undefined);
    setInputKey((prev) => prev + 1);
    refocusPrompt();
  };

  const handleStartPentest = (
    targets: string[],
    sessionConfig: SessionConfig,
  ) => {
    setShowPentestDialog(false);
    setPendingPentestFlags(undefined);

    const target = targets[0] ?? "";
    const skillArgs: Record<string, string> = {};
    if (target) skillArgs.target = target;
    if (sessionConfig.codebasePath) skillArgs.cwd = sessionConfig.codebasePath;
    const creds = sessionConfig.authCredentials
      ? Array.isArray(sessionConfig.authCredentials)
        ? sessionConfig.authCredentials[0]
        : sessionConfig.authCredentials
      : undefined;
    if (creds?.loginUrl) skillArgs["auth-url"] = creds.loginUrl;
    if (creds?.username) skillArgs["auth-user"] = creds.username;
    if (creds?.password) skillArgs["auth-pass"] = creds.password;
    if (sessionConfig.authenticationInstructions)
      skillArgs["auth-instructions"] = sessionConfig.authenticationInstructions;
    if (sessionConfig.scopeConstraints?.allowedHosts?.length)
      skillArgs.hosts = sessionConfig.scopeConstraints.allowedHosts.join(",");
    if (sessionConfig.scopeConstraints?.allowedPorts?.length)
      skillArgs.ports = sessionConfig.scopeConstraints.allowedPorts
        .map(String)
        .join(",");
    if (sessionConfig.scopeConstraints?.strictScope) skillArgs.strict = "true";
    if (sessionConfig.prompt) skillArgs.prompt = sessionConfig.prompt;

    const isBlackbox = !sessionConfig.codebasePath;

    route.navigate({
      type: "operator",
      nonce: Date.now(),
      initialConfig: {
        requireApproval: false,
        target,
        defaultV2Mode: false,
        sandbox: isBlackbox,
        headers: sessionConfig.headers,
      },
      initialSkill: { slug: "pentest", args: skillArgs },
    });
  };

  // Check if we're on the home route
  const isHomeRoute = route.data.type === "base" && route.data.path === "home";

  return (
    <box
      flexDirection="column"
      alignItems="center"
      flexGrow={1}
      width="100%"
      maxHeight="100%"
      overflow="hidden"
      backgroundColor={colors.background}
    >
      <CommandDisplay
        focusIndex={focusIndex}
        inputKey={inputKey}
        onOpenAuthDialog={() => setShowAuthDialog(true)}
        onOpenModelDialog={() => setShowModelDialog(true)}
      />

      <Footer cwd={cwd} showExitWarning={showExitWarning} />

      {showSessionsDialog && (
        <SessionsDisplay onClose={handleCloseSessionsDialog} />
      )}

      {showShortcutsDialog && (
        <ShortcutsDialog
          open={showShortcutsDialog}
          onClose={handleCloseShortcutsDialog}
        />
      )}

      {showThemeDialog && <ThemePicker onClose={handleCloseThemeDialog} />}

      {showAdvancedDialog && (
        <AdvancedSettings onClose={handleCloseAdvancedDialog} />
      )}

      {showModelDialog && (
        <ModelPickerDialog onClose={handleCloseModelDialog} />
      )}

      {showProvidersDialog && (
        <ProviderManager
          onClose={handleCloseProvidersDialog}
          onOpenModelDialog={() => {
            setShowProvidersDialog(false);
            setShowModelDialog(true);
          }}
        />
      )}

      {showCreditsDialog && (
        <CreditsFlow
          onClose={handleCloseCreditsDialog}
          onOpenAuthDialog={() => {
            setShowCreditsDialog(false);
            setReturnToCredits(true);
            setShowAuthDialog(true);
          }}
        />
      )}

      {showHelpDialog && <HelpDialog onClose={handleCloseHelpDialog} />}

      {showSkillsDialog && (
        <SkillsDialog
          onClose={handleCloseSkillsDialog}
          initialSlug={pendingSkillSlug}
        />
      )}

      {showAuthDialog && <AuthFlow onClose={handleCloseAuthDialog} />}

      {showPentestDialog && (
        <WebWizard
          onClose={handleClosePentestDialog}
          onStartPentest={handleStartPentest}
          initialTarget={pendingPentestFlags?.target}
          autoMode={pendingPentestFlags?.auto}
          initialName={pendingPentestFlags?.name}
          initialAuthUrl={pendingPentestFlags?.authUrl}
          initialAuthUser={pendingPentestFlags?.authUser}
          initialAuthPass={pendingPentestFlags?.authPass}
          initialAuthInstructions={pendingPentestFlags?.authInstructions}
          initialHosts={pendingPentestFlags?.hosts}
          initialPorts={pendingPentestFlags?.ports}
          initialStrict={pendingPentestFlags?.strict}
          initialHeadersMode={pendingPentestFlags?.headersMode}
          initialCustomHeaders={pendingPentestFlags?.customHeaders}
          initialModel={pendingPentestFlags?.model}
          initialPrompt={pendingPentestFlags?.prompt}
          initialThreatModel={pendingPentestFlags?.threatModel}
        />
      )}
    </box>
  );
}

const RouteSwitch = createSwitch<RoutePath>();

function CommandDisplay({
  focusIndex,
  inputKey,
  onOpenAuthDialog,
  onOpenModelDialog,
}: {
  focusIndex: number;
  inputKey: number;
  onOpenAuthDialog: () => void;
  onOpenModelDialog: () => void;
}) {
  const route = useRoute();
  const config = useConfig();
  const { colors } = useTheme();

  const handleAcceptPolicy = async () => {
    await config.update({ responsibleUseAccepted: true });
    route.navigate({
      type: "base",
      path: config.data.ollama?.models.length ? "home" : "auth",
    });
  };

  if (route.data.type === "base") {
    const routePath = route.data.path;
    return (
      <box
        flexDirection="column"
        width="100%"
        maxHeight="100%"
        alignItems="center"
        justifyContent="center"
        flexGrow={1}
        flexShrink={1}
        overflow="hidden"
        gap={2}
        backgroundColor={colors.background}
      >
        {/* routes to have: home (chat), responsible use, session, global config route */}
        {/* when user either runs command or simply enters message: extract args etc, create session with related config, route to session */}
        {/* on startup, check if responsible use has been agreed, if not route to resp use route */}

        <RouteSwitch condition={routePath}>
          <RouteSwitch.Case when="disclosure">
            <ResponsibleUseDisclosure onAccept={handleAcceptPolicy} />
          </RouteSwitch.Case>
          <RouteSwitch.Case when="home">
            <ChatApp />
          </RouteSwitch.Case>
          <RouteSwitch.Case when="operator">
            <HITLWizard
              initialTarget={route.data.options?.target}
              initialName={route.data.options?.name}
              initialRequireApproval={route.data.options?.requireApproval}
              initialModel={route.data.options?.model}
            />
          </RouteSwitch.Case>
          <RouteSwitch.Case when="auth">
            <AuthFlow
              hideEsc
              onClose={() => {
                if (hasAnyProviderConfigured(config.data)) {
                  route.navigate({ type: "base", path: "home" });
                } else {
                  route.navigate({ type: "base", path: "providers" });
                }
              }}
            />
          </RouteSwitch.Case>
          <RouteSwitch.Case when="providers">
            <ProviderManager onOpenModelDialog={onOpenModelDialog} />
          </RouteSwitch.Case>
          <RouteSwitch.Case when="models">
            <ModelsDisplay />
          </RouteSwitch.Case>
          <RouteSwitch.Case when="credits">
            <CreditsFlow onOpenAuthDialog={onOpenAuthDialog} />
          </RouteSwitch.Case>
        </RouteSwitch>
      </box>
    );
  }

  // Session route - render SessionView which handles pentest execution
  if (route.data.type === "operator") {
    return (
      <OperatorDashboard
        key={route.data.sessionId ?? route.data.nonce ?? "new"}
        sessionId={route.data.sessionId}
        initialMessage={route.data.initialMessage}
        initialConfig={route.data.initialConfig}
      />
    );
  }

  if (route.data.type === "pentest") {
    // All pentest sessions now render via operator dashboard.
    // The dedicated pentest view has been consolidated into the operator view
    // via the pentest skill.
    return <OperatorDashboard sessionId={route.data.sessionId} />;
  }

  return null;
}

export async function startTui(options: TuiOptions = {}) {
  // OpenTUI is about to own the screen — route logs to file, not stderr.
  routeLogsToErrorFile();

  let appConfig = await config.get();
  if (options.sessionId) {
    if (!appConfig.responsibleUseAccepted) {
      throw new Error(
        "Run pensar to complete setup before resuming a session.",
      );
    }
    await sessions.get(options.sessionId);
  }
  if (options.modelId) {
    appConfig = { ...appConfig, selectedModelId: options.modelId };
    if (!getSavedModelForConfig(appConfig)) {
      throw new Error(`The saved model is unavailable: ${options.modelId}`);
    }
  }

  // Before the TUI takes the screen, so a config error prints plainly.
  const mcpFlags = options.mcp ?? { disabled: false };
  const mcpServers = createSessionMcpServers(
    await loadCliMcpConfig(mcpFlags),
    mcpFlags,
  );

  registerBuiltinThemes();

  const themeName = appConfig.theme ?? "apex";
  let mode: ColorMode;
  if (appConfig.themeMode === "dark" || appConfig.themeMode === "light") {
    mode = appConfig.themeMode;
  } else {
    mode = await detectTerminalMode();
  }

  const transparent = appConfig.transparentBackground ?? false;
  const themeColors = resolveThemeColors(
    getTheme(themeName),
    mode,
    transparent,
  );
  overlayThemeRef.current = themeColors;

  // Standalone TUI entrypoint: own the optional OTel runtime (returns the
  // CLI-started instance when invoked via `pensar`, a fresh one otherwise;
  // no-op without an OTLP endpoint).
  const observabilityRuntime = startObservabilityRuntime();

  const renderer = await createCliRenderer({
    exitOnCtrlC: false,
    consoleOptions: buildConsoleOptions(themeColors),
    // Opaque themes paint over this; transparent mode leaves it showing through.
    backgroundColor: RGBA.defaultBackground(),
  });

  const { copyToClipboard } = createClipboardManager(renderer);
  setupAutoCopy(renderer, copyToClipboard);

  const herdr = createHerdrReporter();
  const exitWith = installObservabilityExitHandlers(
    {
      ...observabilityRuntime,
      shutdown: async () => {
        const [result] = await Promise.all([
          observabilityRuntime.shutdown().catch(() => "completed" as const),
          herdr.release(),
          mcpServers.closeAll(),
        ]);
        return result;
      },
    },
    {
      cleanup: () => {
        cleanupTerminalFocusMode();
        renderer.destroy();
      },
      onError: (error, source) => {
        const uncaught = source === "uncaughtException";
        const label = uncaught ? "Uncaught exception:" : "Unhandled rejection:";
        console.error(label, error);
        writeErrorLog(error, uncaught ? "UNCAUGHT" : "UNHANDLED_REJECTION");
      },
    },
  );
  const cleanup = () => exitWith(0);

  const obfuscateEnabled = process.env.PENSAR_OBFUSCATE === "1";
  // Herdr must be able to restore the session before dashboard effects run.
  const resumeArgv = ["pensar"];
  if (options.sessionId) {
    resumeArgv.push("--resume", options.sessionId);
    const model =
      getSavedModelForConfig(appConfig) ?? getDefaultModelForConfig(appConfig);
    if (model) resumeArgv.push("--model", model.id);
  }
  if (obfuscateEnabled) resumeArgv.push("--obfuscate");
  resumeArgv.push(...mcpServers.launchArgs);
  herdr.report({
    state: options.sessionId ? "working" : "idle",
    session: { id: options.sessionId, resumeArgv },
  });

  createRoot(renderer).render(
    <ObfuscationProvider initialEnabled={obfuscateEnabled}>
      <ThemeProvider
        initialTheme={themeName}
        initialMode={mode}
        initialTransparent={transparent}
      >
        <ConsoleThemeSync />
        <TerminalDimensionsProvider>
          <ToastProvider>
            <ErrorBoundary>
              <HerdrProvider reporter={herdr}>
                <SessionMcpServersProvider value={mcpServers}>
                  <App
                    appConfig={appConfig}
                    onExit={cleanup}
                    initialSessionId={options.sessionId}
                  />
                </SessionMcpServersProvider>
              </HerdrProvider>
            </ErrorBoundary>
            <ToastContainer />
          </ToastProvider>
        </TerminalDimensionsProvider>
      </ThemeProvider>
    </ObfuscationProvider>,
  );
}

if (import.meta.main) {
  await startTui(parseTuiArgs(process.argv.slice(2)));
}
