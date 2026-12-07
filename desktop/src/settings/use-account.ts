import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "../view/bridge";
import type { AccountRequest, AccountState } from "./contract";

export function useAccount(initialAction: "inspect" | "switch" = "inspect") {
  const [account, setAccount] = useState<AccountState>({ stage: "loading" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [statusError, setStatusError] = useState("");
  const generation = useRef(0);
  const mounted = useRef(false);

  const act = useCallback(async (request: AccountRequest) => {
    if (!mounted.current) return;
    const id = ++generation.current;
    setBusy(true);
    setError("");
    setStatusError("");
    try {
      const next = await api.accountAction(request);
      if (mounted.current && id === generation.current) {
        setAccount(next);
        return next;
      }
    } catch (error) {
      if (mounted.current && id === generation.current) {
        setError(error instanceof Error ? error.message : String(error));
      }
    } finally {
      if (mounted.current && id === generation.current) setBusy(false);
    }
  }, []);

  useEffect(() => {
    mounted.current = true;
    void act({ action: initialAction, mode: "desktop" });
    return () => {
      mounted.current = false;
      generation.current++;
      void api.accountAction({ action: "cancel" }).catch(console.error);
    };
  }, [act, initialAction]);

  const pending =
    account.stage === "loading" ||
    account.stage === "authorize" ||
    account.stage === "create";
  useEffect(() => {
    if (!pending || busy) return;
    let active = true;
    let timer: ReturnType<typeof setTimeout>;
    const poll = async () => {
      const id = generation.current;
      try {
        const next = await api.accountStatus();
        if (active && id === generation.current) {
          setAccount(next);
          setStatusError("");
        }
      } catch (error) {
        if (active && id === generation.current) {
          setStatusError(
            error instanceof Error ? error.message : String(error),
          );
        }
      } finally {
        if (active) timer = setTimeout(poll, 750);
      }
    };
    timer = setTimeout(poll, 300);
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [busy, pending]);

  return { account, act, busy, error: error || (pending ? statusError : "") };
}
