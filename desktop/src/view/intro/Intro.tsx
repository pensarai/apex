import { Button } from "@pensarai/design-system/ui/button";
import { ArrowLeft, ArrowRight, ArrowUpRight, Columns3 } from "lucide-react";
import { type ReactNode, useCallback, useEffect, useState } from "react";
import {
  fixtures,
  type IntroVariant,
  isParticleVariant,
  particleFixtures,
} from "./fixtures";
import { IntroStage } from "./IntroStage";
import "./intro.css";

type Selection = IntroVariant | "compare" | "particle-variants";
const allFixtures = [...fixtures, ...particleFixtures.slice(1)];

function useReducedMotion() {
  const [motion, setMotion] = useState(
    () => matchMedia("(prefers-reduced-motion: reduce)").matches,
  );
  useEffect(() => {
    const query = matchMedia("(prefers-reduced-motion: reduce)");
    const change = (event: MediaQueryListEvent) => setMotion(event.matches);
    query.addEventListener("change", change);
    return () => query.removeEventListener("change", change);
  }, []);
  return motion;
}

export type IntroChoice = "login" | "continue";

export function Welcome({
  onChoose,
  windowControls,
  busy,
}: {
  onChoose: (choice: IntroChoice) => void;
  windowControls: ReactNode;
  busy: boolean;
}) {
  const reducedMotion = useReducedMotion();
  const [ready, setReady] = useState(false);
  const showActions = useCallback(() => setReady(true), []);

  return (
    <main
      className="apex-intro apex-intro-welcome"
      data-ready={ready || undefined}
    >
      <div className="intro-toolbar electrobun-webkit-app-region-drag">
        {windowControls}
      </div>
      <section className="intro-hero" aria-label="Welcome to Apex">
        <IntroStage
          variant="particle-crosswind"
          title="logo animation"
          reducedMotion={reducedMotion}
          onIntroReady={showActions}
        />
        <div className="intro-hero-caption">
          <div className="intro-choices" aria-live="polite">
            {ready && (
              <>
                <Button
                  variant="constructive"
                  disabled={busy}
                  onClick={() => onChoose("login")}
                >
                  Log in to Pensar
                </Button>
                <Button
                  variant="ghost"
                  disabled={busy}
                  onClick={() => onChoose("continue")}
                >
                  Continue to Apex <ArrowRight />
                </Button>
              </>
            )}
          </div>
        </div>
      </section>
    </main>
  );
}

export function Intro({ fixture }: { fixture: string | null }) {
  const [selection, select] = useState<Selection>(
    fixture === "compare" || fixture === "particle-variants"
      ? fixture
      : (allFixtures.find(({ id }) => id === fixture)?.id ?? "assembly"),
  );
  const motion = useReducedMotion();

  const particleComparison = selection === "particle-variants";
  const compare = selection === "compare" || particleComparison;
  const active = allFixtures.find(({ id }) => id === selection) ?? fixtures[0];
  const gallery = particleComparison ? particleFixtures : fixtures;

  return (
    <main className={compare ? "apex-intro apex-intro-compare" : "apex-intro"}>
      <div className="intro-toolbar">
        <div className="intro-toolbar-actions">
          {selection === "compare" && (
            <Button
              variant="ghost"
              size="sm"
              onClick={() => select("particle-variants")}
            >
              <Columns3 /> Particle variants
            </Button>
          )}
          {compare ? (
            <Button
              variant="ghost"
              size="sm"
              onClick={() =>
                select(particleComparison ? "compare" : "assembly")
              }
            >
              <ArrowLeft /> {particleComparison ? "All intros" : "Intro"}
            </Button>
          ) : (
            <Button
              variant="ghost"
              size="sm"
              onClick={() =>
                select(
                  isParticleVariant(active.id)
                    ? "particle-variants"
                    : "compare",
                )
              }
            >
              <Columns3 />{" "}
              {isParticleVariant(active.id)
                ? "Compare particles"
                : "Compare variants"}
            </Button>
          )}
        </div>
      </div>

      {compare ? (
        <section className="intro-gallery" aria-labelledby="intro-heading">
          <div className="intro-gallery-heading">
            <h1 id="intro-heading">
              {particleComparison
                ? "Compare particle intros"
                : "Compare intros"}
            </h1>
            <p>Each animation plays in its own loop.</p>
          </div>
          <div className="intro-grid">
            {gallery.map(({ id, title, description }) => (
              <article className="intro-card" key={id}>
                <IntroStage variant={id} title={title} reducedMotion={motion} />
                <div className="intro-card-caption">
                  <div>
                    <h2>{title}</h2>
                    <p>{description}</p>
                  </div>
                  <Button
                    variant="ghost"
                    size="icon-sm"
                    className="intro-icon"
                    aria-label={`Open ${title} individually`}
                    title="Open individually"
                    onClick={() => select(id)}
                  >
                    <ArrowUpRight />
                  </Button>
                </div>
              </article>
            ))}
          </div>
        </section>
      ) : (
        <section className="intro-hero" aria-labelledby="intro-heading">
          <IntroStage
            key={active.id}
            variant={active.id}
            title={active.title}
            reducedMotion={motion}
          />
          <div className="intro-hero-caption">
            <h1 id="intro-heading">Apex</h1>
            <p>{active.title}</p>
          </div>
        </section>
      )}
    </main>
  );
}
