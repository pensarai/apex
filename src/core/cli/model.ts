import { getModelInfo } from "../ai";
import {
  type CustomProviders,
  parseCustomModelId,
  resolveCustomApiKey,
  resolveCustomModel,
} from "../config/customProviders";
import { type HoonifyModel, resolveHoonifyModel } from "../hoonify";
import { type OllamaCatalog, resolveOllamaModel } from "../ollama";

export function resolveExplicitCliModel(options: {
  model?: string;
  localModelName?: string | null;
  provider?: string;
  customProviders?: CustomProviders;
  hoonifyModels?: HoonifyModel[];
  ollama?: OllamaCatalog;
  hoonifyCatalogError?: string;
  basetenCatalogError?: string;
  validateAvailability?: boolean;
}): string | undefined {
  const { model, provider, customProviders } = options;
  if (provider && !model) throw new Error("--model-provider requires --model.");
  if (!model) return undefined;
  if (!provider && model.startsWith("openrouter:")) {
    if (model === options.localModelName)
      throw new Error(
        `Ambiguous model "${model}" also names your local model. Use --model local:${model} for local, select OpenRouter in /models, or use --model-provider openrouter --model ${model.slice("openrouter:".length)} for headless OpenRouter commands.`,
      );
    getModelInfo(model);
    return model;
  }
  if (provider === "openrouter" && !customProviders?.openrouter) {
    const id = model.startsWith("openrouter:") ? model : `openrouter:${model}`;
    getModelInfo(id);
    return id;
  }
  if (!provider && model === options.localModelName) {
    const modelProvider = getModelInfo(model).provider;
    if (modelProvider === "local" || modelProvider === "openrouter")
      return `local:${model}`;
  }
  const id =
    provider === "hoonify" ||
    (provider === "ollama" && !customProviders?.ollama)
      ? `${provider}:${model}`
      : provider
        ? `custom:${provider}:${model}`
        : model;
  if (options.validateAvailability === false) return id;
  if (id.startsWith("ollama:")) resolveOllamaModel(id, options.ollama);
  if (id.startsWith("hoonify:")) {
    if (options.hoonifyCatalogError)
      throw new Error(options.hoonifyCatalogError);
    resolveHoonifyModel(id, options.hoonifyModels);
  }
  const custom = parseCustomModelId(id);
  if (custom) {
    if (
      options.basetenCatalogError &&
      /^baseten(?:-|$)/.test(custom.providerId) &&
      !customProviders?.[custom.providerId]
    )
      throw new Error(options.basetenCatalogError);
    const resolved = resolveCustomModel(id, customProviders);
    resolveCustomApiKey(resolved.provider);
  }
  return id;
}
