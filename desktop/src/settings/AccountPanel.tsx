import { Button } from "@pensarai/design-system/ui/button";
import { useEffect, useState } from "react";
import { api } from "../view/bridge";
import { useAccount } from "./use-account";

export function AccountPanel({
  refresh,
  connect,
  switchWorkspace,
}: {
  refresh: () => void;
  connect: () => void;
  switchWorkspace: () => void;
}) {
  const { account, act, busy, error } = useAccount();
  const [credit, setCredit] = useState<{
    workspace: string;
    balance: number;
  } | null>(null);
  const [balanceBusy, setBalanceBusy] = useState(false);
  const [balanceError, setBalanceError] = useState("");
  const connectedWorkspace =
    account.stage === "connected" ? (account.workspace ?? "") : null;

  useEffect(() => {
    if (connectedWorkspace === null) return;
    refresh();
    let active = true;
    setCredit(null);
    void api
      .desktopBalance()
      .then((value) => {
        if (active) setCredit(value);
      })
      .catch((error) => {
        if (active) setBalanceError(String(error));
      });
    return () => {
      active = false;
    };
  }, [connectedWorkspace, refresh]);

  async function balance() {
    setBalanceBusy(true);
    setBalanceError("");
    try {
      const value = await api.desktopBalance();
      setCredit(value);
      if (!value) setBalanceError("Sign in to view credits.");
    } catch (error) {
      setBalanceError(String(error));
    } finally {
      setBalanceBusy(false);
    }
  }

  return (
    <section className="settings-stack">
      <h3>Pensar Console</h3>
      {account.stage === "loading" && (
        <p role="status">Checking Console connection…</p>
      )}
      {account.stage === "connected" && (
        <p>Connected{account.workspace ? ` to ${account.workspace}` : ""}.</p>
      )}
      {account.stage !== "connected" && account.stage !== "loading" && (
        <>
          {account.stage === "error" && <p role="alert">{account.message}</p>}
          <Button disabled={busy} onClick={connect}>
            {account.stage === "idle" || account.stage === "error"
              ? "Log in to Pensar"
              : "Finish connecting"}
          </Button>
        </>
      )}
      {(account.stage === "connected" ||
        account.stage === "error" ||
        (account.stage === "idle" && account.storedCredentials)) && (
        <div className="actions">
          {account.stage === "connected" && account.canSwitch && (
            <Button disabled={busy} onClick={switchWorkspace}>
              Switch workspace
            </Button>
          )}
          <Button
            disabled={busy}
            onClick={async () => {
              if (await act({ action: "disconnect" })) {
                setCredit(null);
                refresh();
              }
            }}
          >
            {account.stage === "connected"
              ? "Disconnect"
              : "Disconnect saved account"}
          </Button>
        </div>
      )}
      {account.stage === "connected" && (
        <>
          {account.billingReady === false && (
            <p>Your workspace needs billing setup.</p>
          )}
          <h3>Credits</h3>
          {credit || account.balance != null ? (
            <p>
              {credit?.workspace ?? account.workspace} · $
              {(credit?.balance ?? account.balance ?? 0).toFixed(2)}
            </p>
          ) : null}
          <div className="actions">
            <Button disabled={busy || balanceBusy} onClick={balance}>
              Check balance
            </Button>
            <Button disabled={busy} onClick={() => act({ action: "billing" })}>
              Open billing
            </Button>
          </div>
        </>
      )}
      {error && <p role="alert">{error}</p>}
      {balanceError && <p role="alert">{balanceError}</p>}
    </section>
  );
}
