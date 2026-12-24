import type {
  LanguageModelV3Middleware,
  LanguageModelV3StreamPart,
} from "@ai-sdk/provider";
import { currentNativeRolloutOperationKind } from "../ai/native-rollout-evidence";
import { createLogger } from "../logger/structured";
import { scopedLogger } from "../util/lazyLogger";

const log = scopedLogger(() => createLogger("step-interrupt"));

export const STEP_INTERRUPT_REASON = "step-interrupted";

/**
 * Ends the model step in flight with a clean `stop`, keeping the partial text, so the loop's
 * next drain delivers a promoted message. A step that has begun a tool call is left to finish;
 * one inside a reasoning block ends when the block closes.
 */
export interface StepInterrupt {
  /** True when the streaming step will end; false when none is streaming or a tool call has started. */
  interrupt(): boolean;
  middleware: LanguageModelV3Middleware;
}

export interface StepInterruptOptions {
  /** Polled every `pollMs` while a step streams, for a host whose trigger is stored elsewhere; true acts as `interrupt()`. */
  shouldInterrupt?: () => Promise<boolean>;
  pollMs?: number;
}

// Providers report usage only with their finish, so an ended step's billed tokens are unknown.
const UNKNOWN_USAGE = {
  inputTokens: {
    total: undefined,
    noCache: undefined,
    cacheRead: undefined,
    cacheWrite: undefined,
  },
  outputTokens: { total: undefined, text: undefined, reasoning: undefined },
};

export function createStepInterrupt(
  options: StepInterruptOptions = {},
): StepInterrupt {
  const { shouldInterrupt, pollMs = 2_000 } = options;
  let current: (() => boolean) | undefined;
  return {
    interrupt: () => current?.() ?? false,
    middleware: {
      specificationVersion: "v3",
      wrapStream: async ({ doStream, model }) => {
        // A summary or tool repair cut short would be kept as if complete.
        const kind = currentNativeRolloutOperationKind();
        if (kind !== undefined && kind !== "agent.stream") return doStream();
        const source = await doStream();
        const reader = source.stream.getReader();
        const openText = new Set<string>();
        const openReasoning = new Set<string>();
        let toolStarted = false;
        let wanted = false;
        let ended = false;
        let checkFailed = false;
        let timer: ReturnType<typeof setTimeout> | undefined;
        let wake: (() => void) | undefined;
        const interrupted = new Promise<"interrupted">((resolve) => {
          wake = () => resolve("interrupted");
        });
        const endable = () => !toolStarted && openReasoning.size === 0;
        const request = () => {
          if (ended || toolStarted) return false;
          wanted = true;
          if (endable()) wake?.();
          return true;
        };
        current = request;
        const finish = () => {
          ended = true;
          clearTimeout(timer);
          if (current === request) current = undefined;
        };
        const poll = () => {
          if (!shouldInterrupt) return;
          timer = setTimeout(async () => {
            try {
              if (!ended && !wanted && (await shouldInterrupt())) request();
            } catch (error) {
              if (!checkFailed)
                log.warn("model step interrupt check failed", {
                  error: error instanceof Error ? error.message : String(error),
                });
              checkFailed = true;
            }
            if (!ended && !wanted && !toolStarted) poll();
          }, pollMs);
          timer.unref?.();
        };
        poll();
        return {
          ...source,
          stream: new ReadableStream<LanguageModelV3StreamPart>({
            async pull(controller) {
              try {
                const next =
                  wanted && endable()
                    ? "interrupted"
                    : await Promise.race([reader.read(), interrupted]);
                if (next === "interrupted") {
                  finish();
                  for (const id of openText)
                    controller.enqueue({ type: "text-end", id });
                  log.warn(
                    "model step interrupted before the provider reported usage",
                    { provider: model.provider, modelId: model.modelId },
                  );
                  controller.enqueue({
                    type: "finish",
                    usage: UNKNOWN_USAGE,
                    finishReason: {
                      unified: "stop",
                      raw: STEP_INTERRUPT_REASON,
                    },
                  });
                  controller.close();
                  await reader.cancel(STEP_INTERRUPT_REASON).catch(() => {});
                  return;
                }
                if (next.done) {
                  finish();
                  controller.close();
                  return;
                }
                const part = next.value;
                if (part.type === "text-start") openText.add(part.id);
                else if (part.type === "text-end") openText.delete(part.id);
                else if (part.type === "reasoning-start")
                  openReasoning.add(part.id);
                else if (part.type === "reasoning-end")
                  openReasoning.delete(part.id);
                else if (part.type.startsWith("tool-")) {
                  toolStarted = true;
                  clearTimeout(timer);
                } else if (part.type === "finish") finish();
                controller.enqueue(part);
              } catch (error) {
                finish();
                controller.error(error);
              }
            },
            cancel(reason) {
              finish();
              return reader.cancel(reason);
            },
          }),
        };
      },
    },
  };
}
