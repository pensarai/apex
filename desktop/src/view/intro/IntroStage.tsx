import { PensarMark } from "@pensarai/design-system/logos";
import { Button } from "@pensarai/design-system/ui/button";
import { Pause, Play, RotateCcw } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import {
  type IntroVariant,
  isParticleVariant,
  particleSpinEnd,
  stillSeconds,
} from "./fixtures";
import "./intro.css";

const idleFrameInterval = 1000 / 60;

export function IntroStage({
  variant,
  title,
  reducedMotion: reducedMotionOverride,
  onIntroReady,
  compact = false,
}: {
  variant: IntroVariant;
  title: string;
  reducedMotion?: boolean;
  onIntroReady?: () => void;
  compact?: boolean;
}) {
  const [systemReducedMotion, setSystemReducedMotion] = useState(
    () =>
      typeof matchMedia === "function" &&
      matchMedia("(prefers-reduced-motion: reduce)").matches,
  );
  useEffect(() => {
    if (reducedMotionOverride !== undefined) return;
    const query = matchMedia("(prefers-reduced-motion: reduce)");
    const change = (event: MediaQueryListEvent) =>
      setSystemReducedMotion(event.matches);
    query.addEventListener("change", change);
    return () => query.removeEventListener("change", change);
  }, [reducedMotionOverride]);
  const reducedMotion = reducedMotionOverride ?? systemReducedMotion;
  const [choice, setChoice] = useState<boolean>();
  const playing = choice ?? !reducedMotion;
  const showStill = reducedMotion && choice === undefined;
  const [available, setAvailable] = useState(true);
  const stageRef = useRef<HTMLDivElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const progressRef = useRef<HTMLSpanElement>(null);
  const playingRef = useRef(playing);
  const reset = useRef<() => void>(undefined);
  const syncPlayback = useRef<(showStill: boolean) => void>(undefined);
  const welcome = onIntroReady !== undefined;

  useEffect(() => {
    playingRef.current = playing;
    syncPlayback.current?.(showStill);
  }, [playing, showStill]);

  useEffect(() => {
    const stage = stageRef.current;
    const canvas = canvasRef.current;
    const progress = progressRef.current;
    if (!stage || !canvas) return;

    let disposed = false;
    let ready = false;
    const reveal = () => {
      if (ready) return;
      ready = true;
      onIntroReady?.();
    };
    let cleanup: (() => void) | undefined;
    void import("./intro-scene")
      .then(({ createIntroScene }) => {
        if (disposed) return;
        const scene = createIntroScene(canvas, variant, !welcome && !compact);
        let animation = 0;
        let previous: number | undefined;
        const still = isParticleVariant(variant)
          ? particleSpinEnd
          : stillSeconds;
        let seconds = playingRef.current && !compact ? 0 : still;
        let inView = true;
        let contextLost = false;
        let painted = false;
        let pointerBounds: DOMRect | undefined;
        let pointerX = 0;
        let pointerY = 0;
        let pointerQueued = false;
        let pointerActiveUntil = 0;
        let nextIdleFrame = 0;

        const draw = () => {
          if (contextLost) return;
          if (pointerQueued && pointerBounds) {
            pointerQueued = false;
            const { left, top, width, height } = pointerBounds;
            const x = (pointerX - left) / width;
            const y = (pointerY - top) / height;
            if (x < 0 || x > 1 || y < 0 || y > 1) scene.clearPointer();
            else scene.movePointer(x * 2 - 1, 1 - y * 2);
          }
          const phase = scene.draw(seconds);
          if (progress) progress.style.transform = `scaleX(${phase})`;
          if (!painted) {
            stage.dataset.rendered = "true";
            painted = true;
          }
          if (welcome && seconds >= particleSpinEnd) reveal();
        };
        const shouldPlay = () =>
          playingRef.current && inView && !document.hidden && !contextLost;
        const frame = (now: number) => {
          animation = 0;
          if (previous !== undefined) seconds += (now - previous) / 1000;
          previous = now;
          const idle = welcome && ready && now >= pointerActiveUntil;
          if (!idle || now + 0.5 >= nextIdleFrame) {
            const deadline =
              idle && now - nextIdleFrame < idleFrameInterval
                ? nextIdleFrame
                : now;
            nextIdleFrame = deadline + idleFrameInterval;
            draw();
          }
          if (shouldPlay()) animation = requestAnimationFrame(frame);
        };
        const sync = () => {
          if (shouldPlay()) {
            if (!animation) animation = requestAnimationFrame(frame);
          } else {
            cancelAnimationFrame(animation);
            animation = 0;
            previous = undefined;
            nextIdleFrame = 0;
          }
        };
        const updatePointerBounds = () => {
          pointerBounds = stage.getBoundingClientRect();
        };
        const resize = () => {
          const { clientWidth, clientHeight } = stage;
          if (!clientWidth || !clientHeight) return;
          if (welcome) updatePointerBounds();
          scene.resize(clientWidth, clientHeight);
          draw();
        };
        const lost = (event: Event) => {
          event.preventDefault();
          contextLost = true;
          painted = false;
          delete stage.dataset.rendered;
          setAvailable(false);
          reveal();
          sync();
        };
        const restored = () => {
          contextLost = false;
          setAvailable(true);
          resize();
          sync();
        };
        const trackPointer = (event: PointerEvent) => {
          if (event.pointerType !== "mouse" || !playingRef.current) return;
          pointerX = event.clientX;
          pointerY = event.clientY;
          pointerQueued = true;
          pointerActiveUntil = performance.now() + 600;
        };
        const clearPointer = () => {
          pointerQueued = false;
          scene.clearPointer();
        };

        const sizeObserver = new ResizeObserver(resize);
        const visibilityObserver = new IntersectionObserver(([entry]) => {
          inView = entry.isIntersecting;
          sync();
        });
        cleanup = () => {
          reset.current = undefined;
          syncPlayback.current = undefined;
          cancelAnimationFrame(animation);
          sizeObserver.disconnect();
          visibilityObserver.disconnect();
          document.removeEventListener("visibilitychange", sync);
          canvas.removeEventListener("webglcontextlost", lost);
          canvas.removeEventListener("webglcontextrestored", restored);
          if (welcome) {
            window.removeEventListener("pointermove", trackPointer);
            window.removeEventListener("scroll", updatePointerBounds);
            window.removeEventListener("blur", clearPointer);
            document.documentElement.removeEventListener(
              "pointerleave",
              clearPointer,
            );
          }
          delete stage.dataset.rendered;
          scene.dispose();
        };

        reset.current = () => {
          seconds = 0;
          previous = undefined;
          draw();
        };
        syncPlayback.current = (showStill) => {
          if (showStill) {
            seconds = still;
            previous = undefined;
            draw();
          }
          sync();
        };
        sizeObserver.observe(stage);
        visibilityObserver.observe(stage);
        document.addEventListener("visibilitychange", sync);
        canvas.addEventListener("webglcontextlost", lost);
        canvas.addEventListener("webglcontextrestored", restored);
        if (welcome) {
          window.addEventListener("pointermove", trackPointer, {
            passive: true,
          });
          window.addEventListener("scroll", updatePointerBounds, {
            passive: true,
          });
          window.addEventListener("blur", clearPointer);
          document.documentElement.addEventListener(
            "pointerleave",
            clearPointer,
          );
        }
        resize();
        sync();
      })
      .catch((error) => {
        if (disposed) return;
        cleanup?.();
        cleanup = undefined;
        setAvailable(false);
        reveal();
        console.warn("Apex could not start the 3D intro.", error);
      });

    return () => {
      disposed = true;
      cleanup?.();
    };
  }, [variant, welcome, onIntroReady, compact]);

  return (
    <div className="intro-viewer" data-compact={compact || undefined}>
      <div
        className="intro-stage"
        data-variant={variant}
        data-unavailable={!available || undefined}
        ref={stageRef}
        aria-hidden="true"
      >
        <PensarMark className="intro-mark-fallback" fill="currentColor" />
        <canvas ref={canvasRef} />
      </div>
      <div className="intro-playback">
        {available ? (
          <>
            <Button
              variant="ghost"
              size="icon-sm"
              className="intro-icon"
              aria-label={`${playing ? "Pause" : "Play"} ${title}`}
              title={playing ? "Pause" : "Play"}
              onClick={() => setChoice(!playing)}
            >
              {playing ? <Pause /> : <Play />}
            </Button>
            {!welcome && !compact && (
              <Button
                variant="ghost"
                size="icon-sm"
                className="intro-icon"
                aria-label={`Replay ${title}`}
                title="Replay"
                onClick={() => {
                  reset.current?.();
                  setChoice(true);
                }}
              >
                <RotateCcw />
              </Button>
            )}
          </>
        ) : (
          !welcome &&
          !compact && <span className="intro-muted">3D unavailable</span>
        )}
        {!welcome && !compact && (
          <div
            className="intro-progress"
            hidden={!available}
            aria-hidden="true"
          >
            <span ref={progressRef} />
          </div>
        )}
      </div>
    </div>
  );
}
