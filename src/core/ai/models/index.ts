import {
  type CustomProviders,
  parseCustomModelId,
  resolveCustomModel,
} from "../../config/customProviders";
import { type HoonifyModel, resolveHoonifyModel } from "../../hoonify";
import { type OllamaCatalog, resolveOllamaModel } from "../../ollama";
import type { AIModel, ModelInfo } from "../ai";

// Anthropic, OpenAI, Google, Bedrock — auto-generated from SDK type definitions.
// Re-generate after bumping SDK packages: bun run generate:models
import { ANTHROPIC_MODELS } from "./anthropic";
import { BEDROCK_MODELS } from "./bedrock";
import { getClaudeCapabilities } from "./claude-capabilities";

export {
  type ClaudeThinkingEffort,
  getClaudeCapabilities,
} from "./claude-capabilities";

import {
  CONCENTRATE_MAX_OUTPUT_TOKENS,
  CONCENTRATE_MODELS,
} from "./concentrate";
import { GOOGLE_MODELS } from "./google";
import { INCEPTION_MODELS } from "./inception";
import { INFERENCE_MODELS } from "./inference";
// Bedrock Mantle (OpenAI Responses API) — curated manually.
import { MANTLE_MODELS } from "./mantle";
import { OPENAI_MODELS } from "./openai";
// OpenRouter's public catalog is synced separately from the SDK catalogs.
import { OPENROUTER_MAX_OUTPUT_TOKENS, OPENROUTER_MODELS } from "./openrouter";
import {
  OPENROUTER_COMPATIBILITY_MODELS,
  OPENROUTER_COMPATIBILITY_OUTPUT_TOKENS,
} from "./openrouter-compatibility";
import { PENSAR_MODELS } from "./pensar";

export const AVAILABLE_MODELS: ModelInfo[] = [
  ...ANTHROPIC_MODELS,
  ...OPENAI_MODELS,
  ...GOOGLE_MODELS,
  ...BEDROCK_MODELS,
  ...MANTLE_MODELS,
  ...OPENROUTER_MODELS,
  ...CONCENTRATE_MODELS,
  ...INFERENCE_MODELS,
  ...PENSAR_MODELS,
  ...INCEPTION_MODELS,
];

export function getCanonicalModelId(model: string): string {
  return model.replace(/^openrouter:/, "");
}

export function getModelInfo(model: AIModel): ModelInfo {
  if (model.startsWith("local:"))
    return { id: model, name: model.slice("local:".length), provider: "local" };
  if (model.startsWith("openrouter:")) {
    const canonical = [
      ...OPENROUTER_MODELS,
      ...OPENROUTER_COMPATIBILITY_MODELS,
    ].find(
      (entry) =>
        entry.id === model.slice("openrouter:".length) &&
        entry.provider === "openrouter",
    );
    if (!canonical) throw new Error(`Unknown OpenRouter model ${model}`);
    return { ...canonical, id: model };
  }
  if (model.startsWith("ollama:"))
    return {
      id: model,
      name: model.slice("ollama:".length),
      provider: "ollama",
    };
  if (model.startsWith("hoonify:"))
    return {
      id: model,
      name: model.slice("hoonify:".length),
      provider: "hoonify",
    };
  const custom = parseCustomModelId(model);
  if (custom) return { id: model, name: custom.modelId, provider: "custom" };
  const registeredModel = AVAILABLE_MODELS.find((m) => m.id === model);
  if (registeredModel) return registeredModel;
  const compatibilityModel = OPENROUTER_COMPATIBILITY_MODELS.find(
    (entry) => entry.id === model,
  );
  if (compatibilityModel) return compatibilityModel;
  if (model.startsWith("inference:"))
    throw new Error(
      `Unknown Inference.net model "${model}". Select an available Inference.net model in /models.`,
    );
  return { id: model, name: model, provider: "local" };
}

/**
 * Whether a model must be constrained to ONE tool call per assistant turn.
 *
 * DeepSeek V3.1 emits tool calls via special tokens
 * (`<｜tool▁call▁begin｜>name<｜tool▁sep｜>args<｜tool▁call▁end｜>`). When it
 * emits MULTIPLE tool calls in a single turn, Bedrock's tool-call extraction
 * mis-parses them and drops/empties the arguments of the 2nd+ call (observed:
 * a parallel `get_weather` call came back with `{"city":""}`). Single tool
 * calls parse correctly. The portable mitigation — the one the DeepSeek model
 * card and community use — is to instruct the model to make one tool call per
 * turn (see `SEQUENTIAL_TOOL_CALL_INSTRUCTION` in ai.ts). Qwen3 and Claude
 * parse parallel calls fine, so this is scoped to DeepSeek.
 */
export function prefersSequentialToolCalls(model: AIModel): boolean {
  return /(^|[./:-])deepseek([./:-]|$)/i.test(model);
}

/**
 * Single source of truth for a model's default `max_tokens`. Both
 * `streamResponse`'s budget and the Pensar gateway formatter must agree,
 * so the lookup lives next to the registry it queries against.
 *
 * Adding a Claude model? Add a pattern AND a regression row in
 * `models.test.ts:"recognizes Claude tier-specific budgets"`.
 */
export function getMaxOutputTokens(
  modelId: string,
  customProviders?: CustomProviders,
  hoonifyModels?: HoonifyModel[],
  ollama?: OllamaCatalog,
): number {
  modelId = modelId.replace(/^openrouter:/, "");
  if (modelId.startsWith("ollama:"))
    return resolveOllamaModel(modelId, ollama).model.maxOutputTokens;
  if (modelId.startsWith("hoonify:"))
    return resolveHoonifyModel(modelId, hoonifyModels).maxOutputTokens;
  if (parseCustomModelId(modelId))
    return resolveCustomModel(modelId, customProviders).model.maxOutputTokens;
  const fromPattern = lookupOutputBudgetByPattern(modelId);
  const ctx = [...AVAILABLE_MODELS, ...OPENROUTER_COMPATIBILITY_MODELS].find(
    (entry) => entry.id === modelId,
  )?.contextLength;
  // Reserve ≥25% of the window for input on tiny-context legacy models.
  if (ctx && fromPattern >= ctx * 0.75) {
    return Math.floor(ctx * 0.5);
  }
  return fromPattern;
}

function lookupOutputBudgetByPattern(modelId: string): number {
  if (modelId === "inference:deepseek-v4.1-flash-1017-cyber") return 393_216;
  if (modelId === "chat-latest") return 128_000;
  if (getClaudeCapabilities(modelId)) return 128_000;
  const openRouterBudget =
    OPENROUTER_MAX_OUTPUT_TOKENS[modelId] ??
    OPENROUTER_COMPATIBILITY_OUTPUT_TOKENS[modelId];
  if (openRouterBudget) return openRouterBudget;
  const concentrateBudget = CONCENTRATE_MAX_OUTPUT_TOKENS[modelId];
  if (concentrateBudget) return concentrateBudget;
  // OpenRouter uses dots in Claude version numbers (anthropic/claude-opus-4.6)
  // while native Anthropic uses dashes (claude-opus-4-6-20250929). Normalize
  // digit.digit sequences to dashes so all Claude patterns match both forms.
  const n = modelId.replace(/(\d)\.(\d)/g, "$1-$2");

  // Latest-tier Claude (4.6, 4.7, 4.8) ship 128K output. Match these BEFORE
  // the generic `claude-opus-4-` / `claude-sonnet-4-` catch-alls below —
  // those exist only as a 32K/64K floor for older 4.x revisions and would
  // otherwise clamp a top-tier model to a 4× smaller budget.
  if (
    n.includes("claude-opus-4-6") ||
    n.includes("claude-opus-4-7") ||
    n.includes("claude-opus-4-8") ||
    n.includes("claude-sonnet-4-6") ||
    n.includes("claude-sonnet-4-7") ||
    n.includes("claude-sonnet-4-8")
  ) {
    return 128_000;
  }
  if (
    n.includes("claude-sonnet-4-5") ||
    n.includes("claude-opus-4-5") ||
    n.includes("claude-haiku-4-5")
  ) {
    return 64_000;
  }
  if (n.includes("claude-opus-4-1")) {
    return 32_000;
  }
  if (n.includes("claude-sonnet-4-") || n.includes("claude-3-7-sonnet")) {
    return 64_000;
  }
  if (n.includes("claude-opus-4-")) {
    return 32_000;
  }
  // Bare `claude-{sonnet,opus}-4` (OpenRouter) — generation 4 with no tier
  // suffix. Anthropic-canonical IDs always carry a date / `-v1` suffix so
  // they hit the dashed branches above; the negative-lookahead ensures the
  // bare-form branches only trigger when nothing follows the `-4`.
  if (/claude-sonnet-4(?![-\d])/.test(n)) {
    return 64_000;
  }
  if (/claude-opus-4(?![-\d])/.test(n)) {
    return 32_000;
  }
  if (n.includes("claude-3-5-haiku") || n.includes("claude-3-5-sonnet")) {
    return 8_192;
  }

  // OpenAI families. `getMaxOutputTokens` is now the single source of truth
  // for both `streamResponse`'s budget math AND the value passed as
  // `maxOutputTokens` to `streamText`, so an underestimate here would make
  // `fitMessagesToContext` overly permissive on input — exactly the
  // overflow class this PR closes. Defaults below come from each family's
  // documented max output; the per-model `contextLength` clamp in
  // `getMaxOutputTokens` handles legacy small-window variants.
  if (
    modelId.includes("gpt-5") ||
    /^(?:openai\/|concentrate:|mantle:openai\.)?gpt-6[.-]/.test(modelId)
  ) {
    return 128_000;
  }
  if (modelId.includes("gpt-4.1")) {
    return 32_000;
  }
  if (modelId.includes("gpt-4o")) {
    return 16_000;
  }
  // Reasoning models (o1 / o3 / o4-*) emit up to ~100K incl. reasoning tokens.
  if (
    /\bo1\b/.test(modelId) ||
    /\bo3(\b|-)/.test(modelId) ||
    /\bo4(\b|-)/.test(modelId)
  ) {
    return 100_000;
  }
  if (modelId.includes("gpt-3.5")) {
    return 4_096;
  }

  // Google Gemini families.
  if (modelId.includes("gemini-3")) {
    return 64_000;
  }
  if (modelId.includes("gemini-2.5")) {
    return 65_000;
  }
  // Version-less `*-latest` aliases (registered with 1M context) point to
  // current top-tier Gemini, NOT the legacy 2.0/1.5 generations. Match
  // these BEFORE the `gemini-pro` / `gemini-flash` catch-alls below,
  // otherwise they'd inherit the 8192-token legacy budget — and since
  // `getMaxOutputTokens` is now passed explicitly to `streamText`, that
  // would hard-cap them at 8K instead of the 65K modern default.
  if (
    modelId === "gemini-pro-latest" ||
    modelId === "gemini-flash-latest" ||
    modelId === "gemini-flash-lite-latest"
  ) {
    return 65_000;
  }
  if (
    modelId.includes("gemini-2.0") ||
    modelId.includes("gemini-1.5") ||
    modelId.includes("gemini-pro") ||
    modelId.includes("gemini-flash")
  ) {
    return 8_192;
  }

  // MiniMax M3: match our top-tier Opus output budget (128K) rather than the
  // model's advertised 512K max, keeping ample input headroom for agentic work.
  if (modelId.includes("minimax-m3")) {
    return 128_000;
  }

  if (modelId.includes("laguna-s-2.1")) {
    return 131_072;
  }

  if (modelId.includes("mimo-v2.6-pro")) {
    return 131_072;
  }

  if (modelId.includes("kimi-k3")) {
    return 131_072;
  }

  // Bedrock GLM 5.3 rejects the 128Ki output budget other GLM providers accept.
  if (/^(?:global|us)\.zai\.glm-5\.3$/.test(modelId)) {
    return 128_000;
  }

  if (modelId.includes("glm-5")) {
    return 131_072;
  }

  // DeepSeek V4's larger output window must precede the legacy DeepSeek fallback.
  if (/deepseek-v4[.-]/.test(modelId)) {
    return 384_000;
  }

  // Keep the conservative 8K floor used by Bedrock's legacy DeepSeek models.
  if (modelId.includes("deepseek")) {
    return 8_192;
  }

  // Qwen3.8's first-party 131K output window must precede the Qwen fallback.
  if (modelId.includes("qwen3.8")) {
    return 131_072;
  }

  // Qwen3 Coder ships a 16K max-output window over its 128K+ context. Match the
  // whole `qwen` family so future Bedrock/OpenRouter qwen ids don't silently
  // inherit the 4,096 default.
  if (modelId.includes("qwen")) {
    return 16_000;
  }

  if (modelId.includes("nemotron-3-ultra")) {
    return 16_384;
  }

  return 4_096;
}
