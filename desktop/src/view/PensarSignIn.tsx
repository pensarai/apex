import { PensarMark } from "@pensarai/design-system/logos";
import { Button } from "@pensarai/design-system/ui/button";
import { Input } from "@pensarai/design-system/ui/input";
import { ArrowRight, ArrowUpRight, Check, Copy } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import type { BrowserSignInMethod } from "../settings/contract";
import { useAccount } from "../settings/use-account";
import { api } from "./bridge";
import { WindowControls } from "./WindowControls";
import { WorkspacePicker } from "./WorkspacePicker";
import "./pensar-sign-in.css";

function DeviceCode({ code }: { code: string }) {
  const [feedback, setFeedback] = useState<"copied" | "failed">();
  useEffect(() => {
    if (!feedback) return;
    const timeout = window.setTimeout(() => setFeedback(undefined), 1800);
    return () => window.clearTimeout(timeout);
  }, [feedback]);

  return (
    <div className="pensar-auth-code" aria-label="Device code">
      <div>
        <span className="pensar-auth-label">Device code</span>
        <p className="pensar-auth-code-value">{code}</p>
      </div>
      <Button
        variant="ghost"
        size="sm"
        aria-label="Copy device code"
        onClick={async () => {
          try {
            await navigator.clipboard.writeText(code);
            setFeedback("copied");
          } catch {
            setFeedback("failed");
          }
        }}
      >
        {feedback === "copied" ? <Check /> : <Copy />}
        <span role="status">
          {feedback === "copied"
            ? "Copied"
            : feedback === "failed"
              ? "Retry copy"
              : "Copy code"}
        </span>
      </Button>
    </div>
  );
}

export default function PensarSignIn({
  mode,
  onClose,
}: {
  mode: "onboarding" | "connect" | "switch";
  onClose: (connected: boolean) => void;
}) {
  const { account, act, busy, error } = useAccount(
    mode === "switch" ? "switch" : "inspect",
  );
  const [selected, setSelected] = useState("");
  const [connectingTo, setConnectingTo] = useState("");
  const [email, setEmail] = useState("");
  const [code, setCode] = useState("");
  const [showSso, setShowSso] = useState(false);
  const focusHeading = useCallback((heading: HTMLHeadingElement | null) => {
    heading?.focus();
  }, []);
  const [windowError, setWindowError] = useState("");
  const switching = mode === "switch" && account.stage !== "idle";
  const title =
    account.stage === "choose"
      ? "Choose a workspace"
      : account.stage === "create"
        ? "Create a workspace"
        : account.stage === "connected"
          ? "You’re connected"
          : account.stage === "email-code"
            ? "Check your email"
            : account.stage === "browser-required"
              ? "Finish signing in"
              : account.stage === "loading" && connectingTo
                ? "Connecting workspace"
                : switching
                  ? "Switch workspace"
                  : showSso && account.stage === "idle"
                    ? "Company SSO"
                    : "Sign in to Pensar";

  const skip = () => onClose(false);
  const openBrowser = () => void act({ action: "open-browser" });
  const browserSignIn = (method: BrowserSignInMethod, address = email) =>
    void act({ action: "browser-sign-in", method, email: address.trim() });
  const changeMethod = async () => {
    setCode("");
    setShowSso(false);
    setConnectingTo("");
    await act({ action: "cancel" });
    await act({ action: "inspect", mode: "desktop" });
  };
  const emailEntry =
    account.stage === "email-entry" ||
    (account.stage === "idle" && account.desktopAuth);

  return (
    <section
      className="pensar-auth-screen"
      role="dialog"
      aria-modal="true"
      aria-label="Pensar account setup"
    >
      <div className="app-bar electrobun-webkit-app-region-drag">
        <WindowControls
          onAction={(action) =>
            void api
              .windowAction({ action })
              .catch((error) => setWindowError(String(error)))
          }
        />
        <span className="pensar-auth-app">Pensar account</span>
      </div>
      <main className="pensar-auth-main">
        <div className="pensar-auth-content">
          <PensarMark
            className="pensar-auth-mark"
            size={36}
            fill="currentColor"
            aria-hidden="true"
          />
          <h1 key={title} ref={focusHeading} tabIndex={-1}>
            {title}
          </h1>

          {emailEntry && !showSso && (
            <>
              <p className="pensar-auth-description">
                Sign in to connect Apex to your Pensar workspace.
              </p>
              <form
                className="pensar-auth-form"
                onSubmit={(event) => {
                  event.preventDefault();
                  setCode("");
                  void act({ action: "send-email-code", email });
                }}
              >
                <label htmlFor="pensar-email">Email address</label>
                <Input
                  id="pensar-email"
                  name="email"
                  type="email"
                  autoComplete="email"
                  placeholder="you@company.com"
                  maxLength={254}
                  required
                  value={email}
                  onChange={(event) => setEmail(event.target.value)}
                />
                {account.stage === "email-entry" && account.message && (
                  <p className="pensar-auth-error" role="alert">
                    {account.message}
                  </p>
                )}
                <Button
                  className="pensar-auth-primary"
                  variant="constructive"
                  type="submit"
                  disabled={busy || !email.trim()}
                >
                  Email me a code <ArrowRight />
                </Button>
              </form>
              <div className="pensar-auth-methods">
                <Button onClick={() => browserSignIn("google")} disabled={busy}>
                  Google <ArrowUpRight />
                </Button>
                <Button onClick={() => browserSignIn("github")} disabled={busy}>
                  GitHub <ArrowUpRight />
                </Button>
                <Button
                  onClick={() => {
                    setShowSso(true);
                    if (account.stage === "email-entry")
                      void act({ action: "cancel" });
                  }}
                  disabled={busy}
                >
                  Company SSO <ArrowUpRight />
                </Button>
              </div>
            </>
          )}

          {emailEntry && showSso && (
            <>
              <p className="pensar-auth-description">
                Use your work email to continue to your company’s sign-in page.
              </p>
              <form
                className="pensar-auth-form"
                onSubmit={(event) => {
                  event.preventDefault();
                  browserSignIn("sso");
                }}
              >
                <label htmlFor="pensar-sso-email">Work email</label>
                <Input
                  id="pensar-sso-email"
                  name="email"
                  type="email"
                  autoComplete="email"
                  placeholder="you@company.com"
                  maxLength={254}
                  required
                  value={email}
                  onChange={(event) => setEmail(event.target.value)}
                />
                <Button
                  className="pensar-auth-primary"
                  variant="constructive"
                  type="submit"
                  disabled={busy || !email.trim()}
                >
                  Continue with SSO <ArrowUpRight />
                </Button>
              </form>
              <Button
                className="pensar-auth-secondary"
                variant="ghost"
                onClick={() => setShowSso(false)}
              >
                Use another method
              </Button>
            </>
          )}

          {account.stage === "email-code" && (
            <>
              <p className="pensar-auth-description">
                Enter the six-digit sign-in code for{" "}
                <strong>{account.email}</strong>.
              </p>
              <form
                className="pensar-auth-form"
                onSubmit={(event) => {
                  event.preventDefault();
                  void act({
                    action: "verify-email-code",
                    email: account.email,
                    code,
                  });
                }}
              >
                <label htmlFor="pensar-email-code">Sign-in code</label>
                <Input
                  className="pensar-auth-otp"
                  id="pensar-email-code"
                  name="code"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  value={code}
                  maxLength={6}
                  pattern="[0-9]{6}"
                  required
                  placeholder="000000"
                  onChange={(event) =>
                    setCode(event.target.value.replace(/\D/g, ""))
                  }
                />
                {account.message && (
                  <p className="pensar-auth-error" role="alert">
                    {account.message}
                  </p>
                )}
                <Button
                  className="pensar-auth-primary"
                  variant="constructive"
                  type="submit"
                  disabled={busy || code.length !== 6}
                >
                  Verify code <ArrowRight />
                </Button>
              </form>
              <div className="pensar-auth-code-actions">
                <Button variant="ghost" onClick={changeMethod} disabled={busy}>
                  Change email
                </Button>
                <Button
                  variant="ghost"
                  disabled={busy}
                  onClick={() => {
                    setCode("");
                    void act({
                      action: "send-email-code",
                      email: account.email,
                    });
                  }}
                >
                  Resend code
                </Button>
              </div>
            </>
          )}

          {account.stage === "browser-required" && (
            <>
              <p className="pensar-auth-description">
                Pensar needs an additional sign-in step for {account.email}.
                Complete it in your browser to return to Apex.
              </p>
              <Button
                className="pensar-auth-primary"
                variant="constructive"
                onClick={() => browserSignIn("sso", account.email)}
                disabled={busy}
              >
                Continue in browser <ArrowUpRight />
              </Button>
              <Button
                className="pensar-auth-secondary"
                variant="ghost"
                onClick={changeMethod}
              >
                Use another method
              </Button>
            </>
          )}

          {account.stage === "authorize" && (
            <>
              <p className="pensar-auth-description">
                {account.code
                  ? "Complete sign-in in your browser. If Pensar asks for a code, use the one below."
                  : "Finish signing in in your browser. Apex will continue automatically."}
              </p>
              {account.code && (
                <DeviceCode key={account.code} code={account.code} />
              )}
              <p className="pensar-auth-status" role="status">
                Waiting for browser authorization
              </p>
              <Button
                className="pensar-auth-primary"
                variant="constructive"
                onClick={openBrowser}
                disabled={busy}
              >
                {account.code ? "Open sign-in in browser" : "Reopen sign-in"}{" "}
                <ArrowUpRight />
              </Button>
              <Button
                className="pensar-auth-secondary"
                variant="ghost"
                onClick={changeMethod}
              >
                Use another method
              </Button>
            </>
          )}

          {account.stage === "choose" && (
            <>
              <p className="pensar-auth-description">
                Choose the Pensar workspace Apex should connect to.
              </p>
              <WorkspacePicker
                workspaces={account.workspaces}
                selectedId={selected}
                onSelect={setSelected}
                busy={busy}
                onContinue={(workspace) => {
                  setConnectingTo(workspace.name);
                  void act({ action: "select", id: workspace.id });
                }}
              />
              {account.selectionError && (
                <p className="pensar-auth-error" role="alert">
                  {account.selectionError}
                </p>
              )}
            </>
          )}

          {account.stage === "create" && (
            <>
              <p className="pensar-auth-description">
                Create a workspace in Pensar Console. Apex will show it here
                when it’s ready.
              </p>
              <p className="pensar-auth-status" role="status">
                Waiting for a workspace
              </p>
              <Button
                className="pensar-auth-primary"
                variant="constructive"
                onClick={openBrowser}
                disabled={busy}
              >
                Create workspace in browser <ArrowUpRight />
              </Button>
            </>
          )}

          {account.stage === "connected" && (
            <>
              <p className="pensar-auth-description">
                {account.workspace
                  ? `Apex is connected to ${account.workspace}.`
                  : "Apex is connected to your Pensar account."}
              </p>
              {account.billingReady === false && (
                <div className="pensar-auth-notice">
                  <p>
                    This workspace needs billing setup to use Pensar models.
                  </p>
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={busy}
                    onClick={() => void act({ action: "billing" })}
                  >
                    Open billing in browser <ArrowUpRight />
                  </Button>
                </div>
              )}
              <Button
                className="pensar-auth-primary"
                variant="constructive"
                onClick={() => onClose(true)}
              >
                Continue to Apex <ArrowRight />
              </Button>
              {account.canSwitch && (
                <Button
                  className="pensar-auth-secondary"
                  variant="ghost"
                  disabled={busy}
                  onClick={() => {
                    setConnectingTo("");
                    void act({ action: "switch", mode: "desktop" });
                  }}
                >
                  Switch workspace
                </Button>
              )}
            </>
          )}

          {account.stage === "loading" && (
            <p className="pensar-auth-status" role="status">
              {connectingTo
                ? `Connecting to ${connectingTo}…`
                : switching
                  ? "Loading workspaces…"
                  : "Checking Pensar connection…"}
            </p>
          )}

          {((account.stage === "idle" && !emailEntry) ||
            account.stage === "error") && (
            <>
              <p className="pensar-auth-description">
                {switching
                  ? "Apex couldn’t load your Pensar workspaces."
                  : "Connect your Pensar account to use a workspace in Apex."}
              </p>
              {account.stage === "error" && (
                <p className="pensar-auth-error" role="alert">
                  {account.message}
                </p>
              )}
              <Button
                className="pensar-auth-primary"
                variant="constructive"
                disabled={busy}
                onClick={() => {
                  setConnectingTo("");
                  if (switching)
                    void act({ action: "switch", mode: "desktop" });
                  else if (account.stage === "error") void changeMethod();
                  else void act({ action: "login", mode: "desktop" });
                }}
              >
                {switching
                  ? "Retry loading workspaces"
                  : account.stage === "error"
                    ? "Back to sign-in"
                    : "Continue in browser"}
                <ArrowRight />
              </Button>
            </>
          )}

          {(error || windowError) && (
            <p className="pensar-auth-error" role="alert">
              {error || windowError}
            </p>
          )}
          {account.stage !== "connected" && (
            <Button
              className="pensar-auth-secondary"
              variant="ghost"
              onClick={skip}
            >
              {mode === "switch"
                ? "Cancel workspace switch"
                : mode === "onboarding"
                  ? "Continue without Pensar"
                  : "Back to account settings"}
            </Button>
          )}
        </div>
      </main>
    </section>
  );
}
