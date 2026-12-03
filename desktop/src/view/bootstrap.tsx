import { lazy, Suspense, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { Intro, type IntroChoice, Welcome } from "./intro/Intro";
import { WindowControls } from "./WindowControls";
import "./style.css";

const Workspace = lazy(() => import("./main"));

function DesktopLaunch() {
  const [screen, setScreen] = useState<"checking" | "welcome" | IntroChoice>(
    "checking",
  );
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let active = true;
    void import("./bridge")
      .then(({ api }) => api.introCompleted())
      .then((completed) => {
        if (active) setScreen(completed ? "continue" : "welcome");
      })
      .catch((error) => {
        console.warn("Could not read the Apex intro status.", error);
        if (active) setScreen("welcome");
      });

    return () => {
      active = false;
    };
  }, []);

  if (screen === "checking") return null;

  if (screen !== "welcome") {
    return (
      <Suspense fallback={<p className="empty">Opening workspace…</p>}>
        <Workspace signInOnLaunch={screen === "login"} />
      </Suspense>
    );
  }

  return (
    <Welcome
      busy={busy}
      onChoose={(choice) => {
        setBusy(true);
        void import("./bridge")
          .then(({ api }) => api.completeIntro())
          .catch((error) =>
            console.warn("Could not save the Apex intro status.", error),
          )
          .finally(() => setScreen(choice));
      }}
      windowControls={
        <WindowControls
          onAction={(action) =>
            void import("./bridge")
              .then(({ api }) => api.windowAction({ action }))
              .catch(console.error)
          }
        />
      }
    />
  );
}

const root = document.getElementById("root");
if (root) {
  createRoot(root).render(
    window.location.protocol === "views:" ? (
      <DesktopLaunch />
    ) : (
      <Intro
        fixture={new URLSearchParams(window.location.search).get("intro")}
      />
    ),
  );
}
