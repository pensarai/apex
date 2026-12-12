import { describe, expect, it } from "vitest";
import { buildOpenRouterCatalog } from "./sync-openrouter-models";

const entry = (id: string) => ({
  id,
  name: id,
  context_length: 1_048_576,
  architecture: { output_modalities: ["text"] },
  endpoints: ["/api/v1/chat/completions"],
  supported_parameters: ["tools"],
  provider_endpoints: [
    {
      status: 0,
      supported_parameters: ["tools"],
      context_length: 1_000_000,
      max_completion_tokens: 262_144,
    },
  ],
  top_provider: { context_length: 1_000_000, max_completion_tokens: 262_144 },
  pricing: { prompt: "0.000001", completion: "0.000005" },
  reasoning: {
    mandatory: true,
    supported_efforts: ["low", "high", "max"],
    default_effort: "high",
  },
});

describe("OpenRouter catalog sync", () => {
  it("retains saved routes when a later refresh excludes them from discovery", () => {
    const model = entry("vendor/previously-published");
    const first = buildOpenRouterCatalog({ data: [model] }, [], {});
    const second = buildOpenRouterCatalog(
      { data: [{ ...model, context_length: 65_536 }] },
      [],
      {},
      first.reasoning,
      first,
    );
    expect(second.models).toEqual([]);
    expect(second.compatibilityModels).toEqual([
      { ...first.models[0], contextLength: 65_536 },
    ]);
    expect(second.compatibilityBudgets[model.id]).toBe(32_768);
    expect(second.reasoning[model.id]).toEqual(first.reasoning[model.id]);
    const third = buildOpenRouterCatalog(
      { data: [entry("vendor/another")] },
      [],
      {},
      second.reasoning,
      {
        models: second.compatibilityModels,
        budgets: second.compatibilityBudgets,
      },
    );
    expect(third.compatibilityModels).toEqual(second.compatibilityModels);
    expect(third.reasoning[model.id]).toEqual(first.reasoning[model.id]);
  });
  it("adds every interactive model with upstream limits and reasoning", () => {
    const result = buildOpenRouterCatalog(
      { data: [entry("openai/gpt-6.2-sol"), entry("qwen/qwen4-max")] },
      [],
      {},
    );
    expect(result.added).toBe(2);
    expect(result.models.map(({ id }) => id)).toEqual([
      "openai/gpt-6.2-sol",
      "qwen/qwen4-max",
    ]);
    expect(result.models[0]).toMatchObject({
      provider: "openrouter",
      contextLength: 1_000_000,
      inputModalities: ["text"],
    });
    expect(result.budgets["openai/gpt-6.2-sol"]).toBe(131_072);
    expect(result.reasoning["openai/gpt-6.2-sol"]).toEqual(
      entry("model").reasoning,
    );
  });

  it("preserves reviewed and retired routes, limits and retired reasoning", () => {
    const existing = [
      {
        id: "vendor/reviewed",
        name: "Reviewed",
        provider: "openrouter" as const,
        contextLength: 64_000,
        inputModalities: ["text", "image"] as const,
      },
    ];
    const result = buildOpenRouterCatalog(
      { data: [entry("vendor/reviewed")] },
      existing,
      { "vendor/reviewed": 8192 },
    );
    expect(result.models).toEqual(existing);
    expect(result.budgets).toEqual({ "vendor/reviewed": 8192 });
    const retired = buildOpenRouterCatalog(
      { data: [entry("vendor/new")] },
      existing,
      {},
      { "vendor/reviewed": { mandatory: true } },
    );
    expect(retired.models).toContainEqual(existing[0]);
    expect(retired.reasoning["vendor/reviewed"]).toEqual({ mandatory: true });
  });

  it("excludes batch, image-only and variable-price routes", () => {
    const batch = {
      ...entry("vendor/model:batch"),
      endpoints: ["/api/v1/batches"],
    };
    const image = {
      ...entry("vendor/image"),
      architecture: { output_modalities: ["image"] },
    };
    const router = {
      ...entry("openrouter/auto"),
      pricing: { prompt: "-1", completion: "-1" },
    };
    const result = buildOpenRouterCatalog(
      { data: [batch, image, router] },
      [],
      {},
    );
    expect(result.models).toEqual([]);
    expect(result.excluded).toHaveLength(3);
  });

  it("rejects undersized contexts and honors lower output caps", () => {
    const small = {
      ...entry("vendor/small"),
      context_length: 8192,
      top_provider: { context_length: 8192, max_completion_tokens: 8000 },
    };
    const limited = {
      ...entry("vendor/limited"),
      top_provider: { context_length: 1_000_000, max_completion_tokens: 2048 },
    };
    const sub128k = {
      ...entry("vendor/sub128k"),
      context_length: 65_536,
    };
    const floor = {
      ...entry("vendor/floor-128k"),
      context_length: 128_000,
      top_provider: { context_length: 128_000, max_completion_tokens: 100_000 },
    };
    const result = buildOpenRouterCatalog(
      { data: [small, sub128k, entry("qwen/qwen4-35b-a3b"), floor, limited] },
      [],
      {},
    );
    expect(result.models.map(({ id }) => id)).toEqual([
      "vendor/floor-128k",
      "vendor/limited",
    ]);
    expect(result.budgets["vendor/floor-128k"]).toBe(64_000);
    expect(result.budgets["vendor/limited"]).toBe(2048);
  });

  it("rejects prompt-only models and uses the lowest active tool-provider limits", () => {
    const model = {
      ...entry("vendor/tools"),
      provider_endpoints: [
        {
          status: 0,
          supported_parameters: ["tools"],
          context_length: 500_000,
          max_completion_tokens: 65_536,
        },
        {
          status: 0,
          supported_parameters: ["tools"],
          context_length: 1_000_000,
          max_completion_tokens: 131_072,
        },
        {
          status: 0,
          supported_parameters: [],
          context_length: 8192,
          max_completion_tokens: 1024,
        },
        {
          status: -5,
          supported_parameters: ["tools"],
          context_length: 8192,
          max_completion_tokens: 1024,
        },
      ],
    };
    const result = buildOpenRouterCatalog(
      { data: [model, { ...entry("vendor/guard"), supported_parameters: [] }] },
      [],
      {},
    );
    expect(result.models).toHaveLength(1);
    expect(result.models[0].contextLength).toBe(500_000);
    expect(result.budgets["vendor/tools"]).toBe(65_536);
  });

  it("rejects empty, duplicate, malformed and unsupported reasoning data", () => {
    for (const payload of [
      { data: [] },
      { data: [entry("duplicate"), entry("duplicate")] },
      { data: [{ ...entry("broken"), context_length: 0 }] },
      { data: [{ ...entry("no-headroom"), context_length: 1 }] },
      {
        data: [
          {
            ...entry("future"),
            reasoning: { supported_efforts: ["invented"] },
          },
        ],
      },
    ])
      expect(() => buildOpenRouterCatalog(payload, [], {})).toThrow();
  });
});
