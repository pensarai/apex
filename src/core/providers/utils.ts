import { AVAILABLE_MODELS, getModelInfo, type ModelInfo } from "../ai";
import type { Config } from "../config/config";
import {
  AVAILABLE_PROVIDERS,
  type ConfiguredProvider,
  type ProviderType,
} from "./types";

const PROVIDER_PREFERENCE_ORDER: ProviderType[] = [
  "pensar",
  "anthropic",
  "openai",
  "google",
  "openrouter",
  "concentrate",
  "inference",
  "bedrock",
];

const PREFERRED_MODEL_BY_PROVIDER: Record<string, string> = {
  pensar: "pensar:anthropic.claude-opus-4-6-v1",
  anthropic: "claude-opus-4-6",
  openai: "gpt-5.6-sol",
  google: "gemini-3.1-pro-preview",
  openrouter: "anthropic/claude-opus-4.6",
  concentrate: "concentrate:glm-5.3",
  inference: "inference:deepseek-v4.1-flash-1017-cyber",
  bedrock: "anthropic.claude-opus-4-6-v1",
};

export function getConfiguredProviders(config: Config): ConfiguredProvider[] {
  return AVAILABLE_PROVIDERS.map((provider) => {
    const configured = isProviderConfigured(provider.id, config);
    return {
      ...provider,
      configured,
      hasValidKey: configured,
    };
  });
}

function isProviderConfigured(
  providerId: ProviderType,
  config: Config,
): boolean {
  switch (providerId) {
    case "anthropic":
      return !!config.anthropicAPIKey;
    case "openai":
      return !!config.openAiAPIKey;
    case "google":
      return !!config.googleAPIKey;
    case "openrouter":
      return !!config.openRouterAPIKey;
    case "concentrate":
      return !!config.concentrateAPIKey;
    case "inference":
      return !!config.inferenceAPIKey?.trim();
    case "inception":
      return !!config.inceptionAPIKey;
    case "hoonify":
      return !!config.hoonifyAPIKey?.trim();
    case "bedrock":
      return !!config.bedrockAPIKey;
    case "local":
      return !!(
        config.localModelUrl ||
        config.localModelName ||
        process.env.LOCAL_MODEL_URL
      );
    case "pensar":
      return !!(config.pensarAPIKey || config.accessToken);
    default:
      return false;
  }
}

export function hasAnyProviderConfigured(config: Config): boolean {
  return (
    !!config.anthropicAPIKey ||
    !!config.openAiAPIKey ||
    !!config.googleAPIKey ||
    !!config.openRouterAPIKey ||
    !!config.concentrateAPIKey ||
    !!config.inferenceAPIKey?.trim() ||
    !!config.inceptionAPIKey ||
    !!config.hoonifyAPIKey?.trim() ||
    !!config.bedrockAPIKey ||
    !!config.localModelUrl ||
    !!config.localModelName ||
    !!process.env.LOCAL_MODEL_URL ||
    !!config.pensarAPIKey ||
    !!config.accessToken ||
    !!config.ollama?.models.length ||
    Object.keys(config.customProviders ?? {}).length > 0
  );
}

function getModelsByProvider(providerId: ProviderType): ModelInfo[] {
  return AVAILABLE_MODELS.filter((model) => model.provider === providerId);
}

export function getAvailableModels(config: Config): ModelInfo[] {
  const models = AVAILABLE_MODELS.filter((model) => {
    const provider =
      model.provider === "bedrock-mantle" ? "bedrock" : model.provider;
    return isProviderConfigured(provider as ProviderType, config);
  }).map((model) =>
    model.provider === "openrouter" &&
    config.selectedModelId === `openrouter:${model.id}`
      ? { ...model, id: `openrouter:${model.id}` }
      : model,
  );

  for (const [providerId, provider] of Object.entries(
    config.customProviders ?? {},
  )) {
    for (const model of provider.models) {
      models.push({
        id: `custom:${providerId}:${model.id}`,
        name: `${provider.name ?? providerId} / ${model.name ?? model.id}`,
        provider: "custom",
        contextLength: model.contextLength,
      });
    }
  }

  if (isProviderConfigured("local", config) && config.localModelName) {
    models.push({
      id: `local:${config.localModelName}`,
      name: config.localModelName,
      provider: "local",
    });
  }

  if (isProviderConfigured("hoonify", config)) {
    for (const model of config.hoonifyModels ?? []) {
      models.push({
        id: `hoonify:${model.id}`,
        name: model.id,
        provider: "hoonify",
        contextLength: model.contextLength,
      });
    }
  }

  for (const model of config.ollama?.models ?? []) {
    models.push({
      id: `ollama:${model.id}`,
      name: model.id,
      provider: "ollama",
      contextLength: model.contextLength,
    });
  }

  return models;
}

export function getSavedModelForConfig(config: Config): ModelInfo | null {
  let id = config.selectedModelId;
  if (!id) return null;
  const legacyLocal =
    config.modelSelectionVersion !== 1 &&
    id === config.localModelName &&
    isProviderConfigured("local", config);
  if (legacyLocal && id.startsWith("openrouter:")) id = `local:${id}`;
  let info: ModelInfo;
  try {
    info = getModelInfo(id);
  } catch {
    return null;
  }
  if (
    legacyLocal &&
    id === config.localModelName &&
    (info.provider === "local" || info.provider === "openrouter")
  )
    id = `local:${id}`;
  const available = getAvailableModels(config).find((model) => model.id === id);
  // Catalog outages must not silently switch an explicit provider selection.
  return (
    available ??
    (info.provider === "openrouter" &&
    isProviderConfigured("openrouter", config)
      ? info
      : null) ??
    (id.startsWith("ollama:") ? getModelInfo(id) : null) ??
    (id.startsWith("hoonify:") &&
    isProviderConfigured("hoonify", config) &&
    config.hoonifyCatalogError
      ? getModelInfo(id)
      : null)
  );
}

/**
 * Dynamically select the best default model based on which providers are
 * configured.  Priority order: Pensar → Anthropic → OpenAI → Google →
 * OpenRouter → Concentrate → Inference.net → Bedrock. Within each provider the preferred model is an
 * opus-class / flagship model; falls back to the first available model for
 * that provider if the preferred one isn't found.
 */
export function getDefaultModelForConfig(config: Config): ModelInfo | null {
  const available = getAvailableModels(config);
  if (available.length === 0) return null;

  const byProvider = new Map<string, ModelInfo[]>();
  for (const m of available) {
    const list = byProvider.get(m.provider) || [];
    list.push(m);
    byProvider.set(m.provider, list);
  }

  for (const provider of PROVIDER_PREFERENCE_ORDER) {
    const models = byProvider.get(provider);
    if (!models || models.length === 0) continue;

    const preferredId = PREFERRED_MODEL_BY_PROVIDER[provider];
    if (preferredId) {
      const preferred = models.find((m) => m.id === preferredId);
      if (preferred) return preferred;
    }
    return models[0]!;
  }

  return available[0] ?? null;
}
