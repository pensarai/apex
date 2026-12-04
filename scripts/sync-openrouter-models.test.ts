import { describe, expect, it } from "vitest";
import { buildOpenRouterCatalog } from "./sync-openrouter-models";

const entry = (id: string) => ({
  id,
  name: id,
  context_length: 1_048_576,
  architecture: { output_modalities: ["text"] },
  endpoints: ["/api/v1/chat/completions"],
  supported_parameters: ["tools", "tool_choice"],
  top_provider: { context_length: 1_000_000, max_completion_tokens: 262_144 },
  pricing: { prompt: "0.000001", completion: "0.000005" },
  reasoning: {
    mandatory: true,
    supported_efforts: ["low", "high", "max"],
    default_effort: "high",
  },
});

describe("OpenRouter catalog sync", () => {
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

  it("excludes batch, image-only, variable-price, no-tools, small-context and small Qwen4 routes", () => {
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
    const noTools = {
      ...entry("meta-llama/llama-guard-4-12b"),
      supported_parameters: ["temperature"],
    };
    const smallContext = {
      ...entry("openai/gpt-3.5-turbo-0613"),
      context_length: 4095,
      top_provider: { context_length: 4095, max_completion_tokens: 3685 },
    };
    const sub128k = {
      ...entry("mistralai/mixtral-8x22b-instruct"),
      context_length: 65_536,
      top_provider: { context_length: 65_536, max_completion_tokens: 32_768 },
    };
    const smallQwen4 = entry("qwen/qwen4-35b-a3b");
    const result = buildOpenRouterCatalog(
      {
        data: [
          batch,
          image,
          router,
          noTools,
          smallContext,
          sub128k,
          smallQwen4,
        ],
      },
      [],
      {},
    );
    expect(result.models).toEqual([]);
    expect(result.excluded).toHaveLength(7);
  });

  it("leaves input headroom on 128K models and honors lower output caps", () => {
    const floor = {
      ...entry("vendor/floor-128k"),
      context_length: 128_000,
      top_provider: { context_length: 128_000, max_completion_tokens: 100_000 },
    };
    const limited = {
      ...entry("vendor/limited"),
      top_provider: { context_length: 1_000_000, max_completion_tokens: 2048 },
    };
    const result = buildOpenRouterCatalog({ data: [floor, limited] }, [], {});
    expect(result.budgets).toMatchObject({
      "vendor/floor-128k": 64_000,
      "vendor/limited": 2048,
    });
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
