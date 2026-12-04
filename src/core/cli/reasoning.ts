import {
  getCanonicalModelId,
  getModelInfo,
  getReasoningCapabilities,
  getReasoningChoices,
  type ReasoningEffort,
  type ReasoningSetting,
  resolveReasoningSetting,
  validateReasoningSetting,
} from "../ai";
import type { Config } from "../config/config";
import { optionValueIndexes } from "./optionValues";

export function getSavedReasoning(
  model: string,
  config: Pick<
    Config,
    | "modelReasoning"
    | "customProviders"
    | "openAIReasoningEffort"
    | "reasoningEnabled"
  >,
): ReasoningSetting | undefined {
  const cap = getReasoningCapabilities(model, config.customProviders);
  let saved = config.modelReasoning?.[model];
  if (saved === undefined) {
    const canonical = getCanonicalModelId(model);
    const alias =
      canonical !== model
        ? canonical
        : getModelInfo(model).provider === "openrouter"
          ? `openrouter:${model}`
          : undefined;
    if (alias) saved = config.modelReasoning?.[alias];
  }
  if (saved !== undefined)
    return getReasoningChoices(cap).includes(saved) ? saved : "default";
  if (cap.control === "none") return undefined;
  return (
    resolveReasoningSetting(
      model,
      {
        enableThinking: config.reasoningEnabled,
        openAIReasoningEffort: config.openAIReasoningEffort,
        customProviders: config.customProviders,
      },
      "model",
    ) ?? "default"
  );
}

export function updateReasoningPreference(
  model: string,
  setting: ReasoningSetting,
  previous: Record<string, ReasoningSetting> = {},
): Record<string, ReasoningSetting> {
  const canonical = getCanonicalModelId(model);
  const preferences = { ...previous, [canonical]: setting };
  if (getModelInfo(model).provider === "openrouter")
    delete preferences[`openrouter:${canonical}`];
  return preferences;
}

export function resolveCliReasoning(
  args: string[],
  model: string,
  config: Pick<
    Config,
    | "modelReasoning"
    | "customProviders"
    | "openAIReasoningEffort"
    | "reasoningEnabled"
  >,
): ReasoningSetting | undefined {
  const optionValues = optionValueIndexes(args);
  const isFlag = (arg: string, i: number) => !optionValues.has(i) && arg;
  const index = args.findIndex(
    (arg, i) =>
      isFlag(arg, i) && (arg === "--effort" || arg.startsWith("--effort=")),
  );
  const enable = args.some(
    (arg, i) => isFlag(arg, i) === "--extended-thinking",
  );
  const disable = args.some(
    (arg, i) => isFlag(arg, i) === "--no-extended-thinking",
  );
  if (Number(index >= 0) + Number(enable) + Number(disable) > 1)
    throw new Error(
      "Use only one of --effort, --extended-thinking, or --no-extended-thinking.",
    );
  if (index >= 0) {
    const value = args[index].startsWith("--effort=")
      ? args[index].slice("--effort=".length)
      : args[index + 1];
    if (!value || value.startsWith("-"))
      throw new Error("--effort requires a level or default.");
    const cap = getReasoningCapabilities(model, config.customProviders);
    if (
      value !== "default" &&
      (cap.control !== "effort" ||
        !cap.efforts.includes(value as ReasoningEffort))
    )
      throw new Error(
        `--effort is not supported at "${value}" for ${model}. Available levels: ${["default", ...cap.efforts].join(", ")}.`,
      );
    return validateReasoningSetting(model, value, config.customProviders);
  }
  if (enable || disable) {
    const cap = getReasoningCapabilities(model, config.customProviders);
    if (cap.control === "none")
      throw new Error(
        `Thinking controls are not known for ${model}; use the model default.`,
      );
    return validateReasoningSetting(
      model,
      enable
        ? cap.control === "effort"
          ? (cap.defaultEffort ?? "default")
          : "enabled"
        : cap.efforts.includes("none")
          ? "none"
          : "disabled",
      config.customProviders,
    );
  }
  return getSavedReasoning(model, config);
}
