import {
  getPensarApiUrl,
  getPensarConsoleUrl,
} from "../../../src/core/api/constants";
import {
  disconnect,
  ensureValidToken,
  fetchWorkspaces,
  isConnected,
  pollForWorkspaceCreation,
  pollLegacyToken,
  pollWorkOSToken,
  selectWorkspace,
  startDeviceFlow,
  validateGateway,
} from "../../../src/core/auth";
import { config } from "../../../src/core/config";
import type { AccountState, SettingsRequests } from "./contract";
import {
  completeOrganizationSelection,
  emailSignIn,
  getDesktopSignInConfig,
  type OrganizationChallenge,
  signInInBrowser,
} from "./sign-in";

export function createAccount(
  openExternal: (url: string) => void,
  activateWindow?: () => void,
) {
  const apiUrl = getPensarApiUrl();
  let state: AccountState = { stage: "idle" };
  let controller: AbortController | undefined;
  let billingUrl: string | undefined;
  let signInConfig: Awaited<ReturnType<typeof getDesktopSignInConfig>>;
  let organizationChallenge: OrganizationChallenge | undefined;
  const idle = (): AccountState =>
    signInConfig ? { stage: "idle", desktopAuth: true } : { stage: "idle" };
  function open(url: string) {
    const parsed = new URL(url);
    if (!["https:", "http:"].includes(parsed.protocol))
      throw new Error("Expected a web URL.");
    openExternal(parsed.href);
  }

  async function select(token: string, id: string, signal: AbortSignal) {
    const result = await selectWorkspace(apiUrl, token, id);
    signal.throwIfAborted();
    await config.update({
      workspaceId: result.workspace.id,
      workspaceSlug: result.workspace.slug,
      gatewaySigningKey: result.signingKey ?? null,
      gatewayUrl: result.gatewayUrl ?? null,
    });
    signal.throwIfAborted();
    billingUrl = result.billingUrl;
    state = {
      stage: "connected",
      workspace: result.workspace.name,
      canSwitch: true,
      balance: result.billing.balance,
      billingReady: result.billing.ready && result.confirmed,
    };
  }
  async function workspaces(
    token: string,
    signal: AbortSignal,
    desktop: boolean,
    useSessionWorkspace = false,
  ) {
    const result = await fetchWorkspaces(apiUrl, token);
    signal.throwIfAborted();
    let choices = result.workspaces;
    if (!choices.length) {
      const url = new URL(
        "/create-workspace?redirect=/credits",
        result.consoleUrl ?? getPensarConsoleUrl(),
      ).href;
      state = { stage: "create", url };
      if (!desktop) open(url);
      choices = await pollForWorkspaceCreation(apiUrl, token, signal);
      signal.throwIfAborted();
    }
    if (choices.length === 1 && !desktop)
      return select(token, choices[0].id, signal);
    const picker: AccountState = {
      stage: "choose",
      workspaces: choices.map(({ id, name, slug }) => ({ id, name, slug })),
    };
    const sessionWorkspace = useSessionWorkspace
      ? choices.find(({ id }) => id === result.sessionWorkspaceId)
      : undefined;
    if (!sessionWorkspace) {
      state = picker;
      return;
    }
    try {
      await select(token, sessionWorkspace.id, signal);
    } catch (error) {
      signal.throwIfAborted();
      state = {
        ...picker,
        selectionError: error instanceof Error ? error.message : String(error),
      };
    }
  }

  async function login(signal: AbortSignal, desktop: boolean) {
    const flow = await startDeviceFlow(apiUrl);
    signal.throwIfAborted();
    if (flow.mode === "workos") {
      const info = flow.deviceInfo;
      state = {
        stage: "authorize",
        url: info.verification_uri_complete,
        code: info.user_code,
      };
      if (!desktop) open(state.url);
      const tokens = await pollWorkOSToken({
        clientId: flow.clientId,
        deviceCode: info.device_code,
        expiresIn: info.expires_in,
        interval: info.interval,
        signal,
      });
      await finishSignIn(tokens, signal, desktop);
    } else {
      const info = flow.deviceInfo;
      state = {
        stage: "authorize",
        url: info.verificationUriComplete,
        code: info.userCode,
      };
      if (!desktop) open(state.url);
      const result = await pollLegacyToken({
        apiUrl,
        clientId: flow.clientId,
        deviceCode: info.deviceCode,
        expiresIn: info.expiresIn,
        interval: info.interval,
        signal,
      });
      signal.throwIfAborted();
      if (!result.apiKey)
        throw new Error("Console did not return a credential.");
      await config.update({
        accessToken: null,
        refreshToken: null,
        pensarAPIKey: result.apiKey,
        workspaceId: result.workspace?.id ?? null,
        workspaceSlug: result.workspace?.slug ?? null,
        gatewaySigningKey: result.signingKey ?? null,
        gatewayUrl: result.gatewayUrl ?? null,
      });
      signal.throwIfAborted();
      state = {
        stage: "connected",
        workspace: result.workspace?.name,
        balance: result.credits?.balance,
      };
    }
  }

  async function finishSignIn(
    tokens: { accessToken: string; refreshToken: string },
    signal: AbortSignal,
    desktop: boolean,
    useSessionWorkspace = false,
  ) {
    signal.throwIfAborted();
    await config.update({
      accessToken: tokens.accessToken,
      refreshToken: tokens.refreshToken,
      pensarAPIKey: null,
      workspaceId: null,
      workspaceSlug: null,
      gatewaySigningKey: null,
      gatewayUrl: null,
    });
    signal.throwIfAborted();
    await workspaces(tokens.accessToken, signal, desktop, useSessionWorkspace);
  }

  function cancel() {
    controller?.abort();
    controller = undefined;
    organizationChallenge = undefined;
  }
  function begin(task: (signal: AbortSignal) => Promise<void>) {
    cancel();
    const next = new AbortController();
    controller = next;
    state = { stage: "loading" };
    void task(next.signal)
      .catch((error) => {
        if (!next.signal.aborted)
          state = {
            stage: "error",
            message: error instanceof Error ? error.message : String(error),
          };
      })
      .finally(() => {
        if (controller === next) controller = undefined;
      });
  }
  return {
    dispose: cancel,
    status: () => state,
    action: async (
      params: SettingsRequests["accountAction"]["params"],
    ): Promise<AccountState> => {
      if (params.action === "open-browser") {
        if (state.stage === "authorize" || state.stage === "create")
          open(state.url);
        return state;
      }
      if (params.action === "billing") {
        open(billingUrl ?? new URL("/credits", getPensarConsoleUrl()).href);
        return state;
      }
      if (params.action === "cancel") {
        cancel();
        state = idle();
        return state;
      }
      if (params.action === "disconnect") {
        cancel();
        await disconnect();
        billingUrl = undefined;
        state = idle();
        return state;
      }
      if (params.action === "browser-sign-in") {
        begin(async (signal) => {
          if (!signInConfig)
            throw new Error("Choose browser sign-in to continue.");
          const result = await signInInBrowser(
            signInConfig.workosClientId,
            params.method,
            params.email,
            (url) => {
              signal.throwIfAborted();
              state = { stage: "authorize", url };
              open(url);
            },
            signal,
            signInConfig.desktopOrganizationSelection,
          );
          signal.throwIfAborted();
          activateWindow?.();
          if (result.stage === "organization-required") {
            organizationChallenge = result.challenge;
            state = {
              stage: "choose",
              workspaces: result.challenge.organizations.map(
                ({ id, name }) => ({
                  id,
                  name,
                  slug: "",
                }),
              ),
            };
            return;
          }
          await finishSignIn(result, signal, true, params.method === "sso");
        });
        return state;
      }
      if (params.action === "select" && organizationChallenge) {
        const challenge = organizationChallenge;
        if (!challenge.organizations.some(({ id }) => id === params.id))
          return state;
        begin(async (signal) => {
          const tokens = await completeOrganizationSelection(
            apiUrl,
            challenge,
            params.id,
            signal,
          );
          await finishSignIn(tokens, signal, true, true);
        });
        return state;
      }
      if (
        params.action === "send-email-code" ||
        params.action === "verify-email-code"
      ) {
        const previous = state;
        begin(async (signal) => {
          const email = params.email.trim();
          const verifying = params.action === "verify-email-code";
          if (!signInConfig) throw new Error("Email sign-in is unavailable.");
          let result: Awaited<ReturnType<typeof emailSignIn>>;
          try {
            result = await emailSignIn(
              apiUrl,
              verifying
                ? { action: "verify", email, code: params.code }
                : { action: "send", email },
              signal,
            );
          } catch (error) {
            signal.throwIfAborted();
            const message =
              error instanceof Error ? error.message : String(error);
            state =
              verifying || previous.stage === "email-code"
                ? { stage: "email-code", email, message }
                : { stage: "email-entry", message };
            return;
          }
          signal.throwIfAborted();
          if (result.stage === "authenticated") {
            await finishSignIn(result, signal, true);
          } else if (result.stage === "browser-required") {
            state = { stage: "browser-required", email };
          } else {
            state = {
              stage: "email-code",
              email,
              message:
                result.stage === "invalid"
                  ? "That code is incorrect or expired. Try again or request a new code."
                  : undefined,
            };
          }
        });
        return state;
      }
      const desktop = "mode" in params && params.mode === "desktop";
      if (params.action === "login") {
        billingUrl = undefined;
        begin((signal) => login(signal, desktop));
        return state;
      }
      if (params.action === "inspect" && (controller || organizationChallenge))
        return state;
      const previous = state;
      begin(async (signal) => {
        const cfg = await config.get();
        signal.throwIfAborted();
        const token = await ensureValidToken(cfg);
        signal.throwIfAborted();
        if (!token) {
          if (desktop && params.action === "inspect" && !signInConfig) {
            signInConfig = await getDesktopSignInConfig(apiUrl, signal);
            signal.throwIfAborted();
          }
          state = {
            ...idle(),
            stage: "idle",
            storedCredentials: isConnected(cfg),
          };
        } else if (params.action === "select") {
          if (
            token.type !== "workos" ||
            previous.stage !== "choose" ||
            !previous.workspaces.some((w) => w.id === params.id)
          )
            throw new Error("Select an available workspace.");
          try {
            await select(token.token, params.id, signal);
          } catch (error) {
            signal.throwIfAborted();
            state = {
              ...previous,
              selectionError:
                error instanceof Error ? error.message : String(error),
            };
          }
        } else if (
          token.type === "workos" &&
          (params.action === "switch" || !cfg.workspaceId)
        ) {
          await workspaces(token.token, signal, desktop);
        } else {
          state = {
            stage: "connected",
            workspace: cfg.workspaceSlug ?? undefined,
            canSwitch: token.type === "workos",
          };
        }
      });
      return state;
    },
    async balance() {
      const result = await validateGateway();
      return result
        ? { balance: result.credits.balance, workspace: result.workspace.name }
        : null;
    },
  };
}
