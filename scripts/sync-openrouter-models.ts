import { mkdir, readFile, writeFile } from "node:fs/promises";
import { parseArgs } from "node:util";
import { z } from "zod";
import type { ModelInfo } from "../src/core/ai/ai";
import {
  OPENROUTER_MAX_OUTPUT_TOKENS,
  OPENROUTER_MODELS,
} from "../src/core/ai/models/openrouter";
import {
  OPENROUTER_COMPATIBILITY_MODELS,
  OPENROUTER_COMPATIBILITY_OUTPUT_TOKENS,
} from "../src/core/ai/models/openrouter-compatibility";
import previousReasoning from "../src/core/ai/models/openrouter-reasoning.json";
import {
  OPENROUTER_REVIEWED_MODELS,
  OPENROUTER_REVIEWED_OUTPUT_TOKENS,
} from "../src/core/ai/models/openrouter-reviewed";

const source = "https://openrouter.ai/api/v1/models";
const MIN_CONTEXT_LENGTH = 128_000;
const smallQwen4Pattern = /^qwen\/qwen4-\d+b(?:$|[-:])/i;
const positiveInteger = z.number().int().positive();
const providerEndpoint = z.object({
  status: z.number(),
  context_length: positiveInteger.nullable(),
  max_completion_tokens: positiveInteger.nullable(),
  supported_parameters: z.array(z.string()),
});
const modelSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  context_length: positiveInteger.min(2),
  architecture: z.object({ output_modalities: z.array(z.string()) }),
  endpoints: z.array(z.string()),
  supported_parameters: z.array(z.string()).default([]),
  provider_endpoints: z.array(providerEndpoint).optional(),
  top_provider: z.object({
    context_length: positiveInteger.min(2).nullable(),
    max_completion_tokens: positiveInteger.nullable(),
  }),
  pricing: z.object({ prompt: z.string(), completion: z.string() }),
  reasoning: z.unknown().optional(),
});
const reasoningSchema = z.object({
  mandatory: z.boolean().optional(),
  default_enabled: z.boolean().optional(),
  supported_efforts: z
    .array(z.enum(["none", "minimal", "low", "medium", "high", "xhigh", "max"]))
    .nullable()
    .optional(),
  default_effort: z
    .enum(["none", "minimal", "low", "medium", "high", "xhigh", "max"])
    .optional(),
  supports_max_tokens: z.boolean().optional(),
});

export function buildOpenRouterCatalog(
  payload: unknown,
  existing: readonly ModelInfo[],
  outputBudgets: Readonly<Record<string, number>>,
  oldReasoning: Readonly<Record<string, unknown>> = {},
  previous: {
    models: readonly ModelInfo[];
    budgets: Readonly<Record<string, number>>;
  } = { models: [], budgets: {} },
) {
  const live = z
    .object({ data: z.array(modelSchema).min(1) })
    .parse(payload).data;
  const byId = new Map(live.map((model) => [model.id, model]));
  if (byId.size !== live.length)
    throw new Error("Duplicate OpenRouter model ID");
  const models = [...existing];
  const known = new Set(models.map(({ id }) => id));
  const budgets = { ...outputBudgets };
  const excluded: { id: string; reason: string }[] = [];
  for (const model of live) {
    if (known.has(model.id)) continue;
    if (
      !model.endpoints.includes("/api/v1/chat/completions") ||
      !model.architecture.output_modalities.includes("text") ||
      !model.supported_parameters.includes("tools")
    ) {
      excluded.push({ id: model.id, reason: "not an interactive text route" });
      continue;
    }
    if (
      [model.pricing.prompt, model.pricing.completion].some(
        (price) =>
          price.trim() === "" ||
          !Number.isFinite(Number(price)) ||
          Number(price) < 0,
      ) ||
      model.top_provider.max_completion_tokens == null ||
      model.top_provider.context_length == null
    ) {
      excluded.push({ id: model.id, reason: "no fixed price or output limit" });
      continue;
    }
    if (!model.provider_endpoints)
      throw new Error(
        `Missing provider endpoints for ${model.id}; download them with the live sync first`,
      );
    const endpoints = model.provider_endpoints.filter(
      (endpoint) =>
        endpoint.status === 0 &&
        endpoint.supported_parameters.includes("tools"),
    );
    if (
      !endpoints.length ||
      endpoints.some(
        (endpoint) =>
          endpoint.context_length == null ||
          endpoint.max_completion_tokens == null,
      )
    ) {
      excluded.push({
        id: model.id,
        reason: "no known limits for all active tool providers",
      });
      continue;
    }
    const contextLength = Math.min(
      model.context_length,
      model.top_provider.context_length,
      ...endpoints.map((endpoint) => endpoint.context_length!),
    );
    // The fitter reserves 10K tokens before system instructions and tool schemas.
    if (contextLength < MIN_CONTEXT_LENGTH) {
      excluded.push({
        id: model.id,
        reason: "context too small for the agent harness",
      });
      continue;
    }
    if (smallQwen4Pattern.test(model.id)) {
      excluded.push({ id: model.id, reason: "small qwen4 route" });
      continue;
    }
    models.push({
      id: model.id,
      name: model.name,
      provider: "openrouter",
      contextLength,
      inputModalities: ["text"],
    });
    // Reserve input headroom and keep the agent's output ceiling at 128 Ki tokens.
    budgets[model.id] = Math.min(
      model.top_provider.max_completion_tokens,
      ...endpoints.map((endpoint) => endpoint.max_completion_tokens!),
      131_072,
      Math.floor(contextLength / 2),
    );
  }
  const activeIds = new Set(models.map(({ id }) => id));
  const compatibilityModels = previous.models
    .filter(({ id }) => !activeIds.has(id))
    .map((model) => {
      const current = byId.get(model.id);
      const contexts = [
        model.contextLength,
        current?.context_length,
        current?.top_provider.context_length,
        ...(current?.provider_endpoints ?? [])
          .filter(
            (endpoint) =>
              endpoint.status === 0 &&
              endpoint.supported_parameters.includes("tools"),
          )
          .map((endpoint) => endpoint.context_length),
      ].filter((limit): limit is number => limit != null);
      return { ...model, contextLength: Math.min(...contexts) };
    });
  const compatibilityBudgets = Object.fromEntries(
    compatibilityModels.flatMap(({ id, contextLength }) => {
      const budget = previous.budgets[id];
      if (budget == null) return [];
      const current = byId.get(id);
      const limits = [
        budget,
        current?.top_provider.max_completion_tokens,
        ...(current?.provider_endpoints ?? [])
          .filter(
            (endpoint) =>
              endpoint.status === 0 &&
              endpoint.supported_parameters.includes("tools"),
          )
          .map((endpoint) => endpoint.max_completion_tokens),
      ].filter((limit): limit is number => limit != null);
      if (contextLength) limits.push(Math.floor(contextLength / 2));
      return [[id, Math.min(...limits)]];
    }),
  );
  const reasoning = Object.fromEntries(
    [...models, ...compatibilityModels].map(({ id }) => {
      const metadata = byId.has(id)
        ? byId.get(id)?.reasoning
        : oldReasoning[id];
      return [id, metadata == null ? null : reasoningSchema.parse(metadata)];
    }),
  );
  return {
    models,
    budgets,
    reasoning,
    compatibilityModels,
    compatibilityBudgets,
    excluded,
    added: models.length - existing.length,
  };
}

async function main() {
  const { values } = parseArgs({
    options: { "catalog-file": { type: "string" } },
  });
  let payload: unknown;
  if (values["catalog-file"]) {
    payload = JSON.parse(await readFile(values["catalog-file"], "utf8"));
  } else {
    const response = await fetch(source, {
      signal: AbortSignal.timeout(30_000),
    });
    if (!response.ok)
      throw new Error(`OpenRouter catalog returned HTTP ${response.status}`);
    payload = await response.json();
    const parsed = z
      .object({ data: z.array(modelSchema).min(1) })
      .parse(payload);
    const known = new Set(OPENROUTER_REVIEWED_MODELS.map(({ id }) => id));
    const candidates = parsed.data.filter(
      (model) =>
        !known.has(model.id) &&
        model.endpoints.includes("/api/v1/chat/completions") &&
        model.architecture.output_modalities.includes("text") &&
        model.supported_parameters.includes("tools"),
    );
    let next = 0;
    await Promise.all(
      Array.from({ length: 6 }, async () => {
        while (next < candidates.length) {
          const model = candidates[next++];
          const response = await fetch(`${source}/${model.id}/endpoints`, {
            signal: AbortSignal.timeout(30_000),
          });
          if (response.status === 404) {
            model.provider_endpoints = [];
            continue;
          }
          if (!response.ok)
            throw new Error(
              `OpenRouter endpoints for ${model.id} returned HTTP ${response.status}`,
            );
          model.provider_endpoints = z
            .object({
              data: z.object({ endpoints: z.array(providerEndpoint) }),
            })
            .parse(await response.json()).data.endpoints;
        }
      }),
    );
    payload = parsed;
    await mkdir(new URL("../.cache/", import.meta.url), { recursive: true });
    await writeFile(
      new URL("../.cache/openrouter-catalog.json", import.meta.url),
      JSON.stringify(payload),
    );
  }
  const result = buildOpenRouterCatalog(
    payload,
    OPENROUTER_REVIEWED_MODELS,
    OPENROUTER_REVIEWED_OUTPUT_TOKENS,
    previousReasoning.models,
    {
      models: [...OPENROUTER_MODELS, ...OPENROUTER_COMPATIBILITY_MODELS],
      budgets: {
        ...OPENROUTER_COMPATIBILITY_OUTPUT_TOKENS,
        ...OPENROUTER_MAX_OUTPUT_TOKENS,
      },
    },
  );
  const registry = `// Generated by scripts/sync-openrouter-models.ts. Existing reviewed limits are preserved.
import type { ModelInfo } from "../ai";

export const OPENROUTER_MAX_OUTPUT_TOKENS: Readonly<Record<string, number>> = ${JSON.stringify(result.budgets, null, 2)};

export const OPENROUTER_MODELS: ModelInfo[] = ${JSON.stringify(result.models, null, 2)};
`;
  await writeFile(
    new URL("../src/core/ai/models/openrouter.ts", import.meta.url),
    registry,
  );
  await writeFile(
    new URL("../src/core/ai/models/openrouter-reasoning.json", import.meta.url),
    `${JSON.stringify({ source, reviewedAt: new Date().toISOString().slice(0, 10), models: result.reasoning }, null, 2)}\n`,
  );
  await writeFile(
    new URL(
      "../src/core/ai/models/openrouter-compatibility.ts",
      import.meta.url,
    ),
    `// Generated by scripts/sync-openrouter-models.ts for saved selections.\nimport type { ModelInfo } from "../ai";\n\nexport const OPENROUTER_COMPATIBILITY_MODELS: ModelInfo[] = ${JSON.stringify(result.compatibilityModels, null, 2)};\nexport const OPENROUTER_COMPATIBILITY_OUTPUT_TOKENS: Readonly<Record<string, number>> = ${JSON.stringify(result.compatibilityBudgets, null, 2)};\n`,
  );
  console.log(
    JSON.stringify({
      models: result.models.length,
      added: result.added,
      excluded: result.excluded.length,
      compatibility: result.compatibilityModels.length,
    }),
  );
}

if (import.meta.main) await main();
