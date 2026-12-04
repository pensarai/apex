import { afterEach, expect, it, vi } from "vitest";
import { resolveExplicitCliModel } from "../../cli/model";
import {
  getAvailableModels,
  getSavedModelForConfig,
} from "../../providers/utils";
import {
  buildOpenRouterProviderOptions,
  buildOpenRouterStructuredProviderOptions,
  getContextWindow,
} from "../ai";
import { getMaxOutputTokens } from "../models";
import { buildModelReasoningOptions } from "../reasoning";
import { buildAuthConfig, getProviderModel } from "../utils";

vi.mock("../models/openrouter-compatibility", () => ({
  OPENROUTER_COMPATIBILITY_MODELS: [
    {
      id: "fixture/previously-published",
      name: "Previously published",
      provider: "openrouter",
      contextLength: 262_144,
    },
  ],
  OPENROUTER_COMPATIBILITY_OUTPUT_TOKENS: {
    "fixture/previously-published": 32_768,
  },
}));

afterEach(() => vi.unstubAllGlobals());

it("keeps qualified OpenRouter selections explicit when a local alias has the same name", () => {
  const id = "openrouter:openai/gpt-oss-120b";
  const config = {
    responsibleUseAccepted: true,
    openRouterAPIKey: "fixture-router-key",
    localModelName: id,
    localModelUrl: "http://127.0.0.1:1234/v1",
    selectedModelId: id,
    modelSelectionVersion: 1 as const,
  };
  expect(() =>
    resolveExplicitCliModel({ model: id, localModelName: id }),
  ).toThrow("Ambiguous model");
  const remote = resolveExplicitCliModel({
    model: id,
    localModelName: id,
    provider: "openrouter",
  });
  expect(remote).toBe(id);
  expect(getSavedModelForConfig(config)).toMatchObject({
    id,
    provider: "openrouter",
  });
  expect(getProviderModel(remote ?? "", buildAuthConfig(config)).provider).toBe(
    "openrouter",
  );
  expect(getProviderModel(remote ?? "", buildAuthConfig(config)).modelId).toBe(
    "openai/gpt-oss-120b",
  );
  const localId = `local:${id}`;
  const local = resolveExplicitCliModel({ model: localId, localModelName: id });
  expect(local).toBe(localId);
  expect(
    getSavedModelForConfig({ ...config, selectedModelId: localId }),
  ).toMatchObject({ id: localId, provider: "local" });
  expect(getProviderModel(local ?? "", buildAuthConfig(config)).provider).toBe(
    "openai.chat",
  );
  expect(getProviderModel(local ?? "", buildAuthConfig(config)).modelId).toBe(
    id,
  );
});

it.each([
  undefined,
  "fixture-router-key",
])("restores pre-qualification local aliases with OpenRouter configured: %s", (openRouterAPIKey) => {
  const id = "openrouter:openai/gpt-oss-120b";
  const config = {
    responsibleUseAccepted: true,
    openAiAPIKey: "fixture-openai-key",
    openRouterAPIKey,
    localModelName: id,
    localModelUrl: "http://127.0.0.1:1234/v1",
    selectedModelId: id,
  };
  expect(getSavedModelForConfig(config)).toMatchObject({
    id: `local:${id}`,
    provider: "local",
  });
  expect(
    getSavedModelForConfig({
      ...config,
      selectedModelId: `local:${id}`,
      modelSelectionVersion: 1,
    }),
  ).toMatchObject({ id: `local:${id}`, provider: "local" });
});

it.each([
  "~anthropic/claude-opus-latest",
  "openrouter:~anthropic/claude-opus-latest",
])("preserves Anthropic caching for %s", (id) => {
  for (const options of [
    buildOpenRouterProviderOptions(id),
    buildOpenRouterStructuredProviderOptions(id),
  ]) {
    expect(options).toEqual({
      openrouter: { cache_control: { type: "ephemeral" } },
    });
  }
});

it("restores legacy local selections and keeps explicit remote selections across local renames", async () => {
  const id = "openai/gpt-oss-120b";
  const config = {
    responsibleUseAccepted: true,
    localModelUrl: "http://127.0.0.1:1234/v1",
    localModelName: id,
    selectedModelId: id,
    openRouterAPIKey: "fixture-router-key",
  };
  const available = getAvailableModels(config);
  expect(available).toContainEqual(
    expect.objectContaining({ id: `local:${id}`, provider: "local" }),
  );
  expect(available).toContainEqual(
    expect.objectContaining({ id, provider: "openrouter" }),
  );
  expect(getSavedModelForConfig(config)?.id).toBe(`local:${id}`);
  expect(
    getSavedModelForConfig({ ...config, modelSelectionVersion: 1 }),
  ).toMatchObject({ id, provider: "openrouter" });
  expect(
    getSavedModelForConfig({ ...config, selectedModelId: `openrouter:${id}` })
      ?.provider,
  ).toBe("openrouter");
  const renamed = {
    ...config,
    localModelName: "renamed-local-model",
    selectedModelId: `openrouter:${id}`,
  };
  expect(getSavedModelForConfig(renamed)?.id).toBe(`openrouter:${id}`);
  expect(getAvailableModels(renamed)).toContainEqual(
    expect.objectContaining({ id: `openrouter:${id}`, provider: "openrouter" }),
  );
  const fetchMock = vi.fn(
    async (_input: RequestInfo | URL, _init?: RequestInit) =>
      Response.json({
        id: "fixture",
        created: 1,
        model: id,
        choices: [
          {
            index: 0,
            finish_reason: "stop",
            message: { role: "assistant", content: "ok" },
          },
        ],
        usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 },
      }),
  );
  vi.stubGlobal("fetch", fetchMock);
  const auth = buildAuthConfig(config);
  for (const selected of [
    getSavedModelForConfig(config)?.id,
    resolveExplicitCliModel({ model: id, localModelName: id }),
  ]) {
    if (!selected) throw new Error("Expected the legacy local selection");
    await getProviderModel(selected, auth).doGenerate({
      prompt: [
        { role: "user", content: [{ type: "text", text: "private fixture" }] },
      ],
    });
    const call = fetchMock.mock.lastCall;
    expect(String(call?.[0])).toBe("http://127.0.0.1:1234/v1/chat/completions");
    expect(new Headers(call?.[1]?.headers).get("authorization")).not.toBe(
      "Bearer fixture-router-key",
    );
    expect(JSON.parse(String(call?.[1]?.body)).model).toBe(id);
  }
  const explicitRemote = resolveExplicitCliModel({
    model: `openrouter:${id}`,
    localModelName: id,
  });
  await getProviderModel(explicitRemote ?? "", auth).doGenerate({ prompt: [] });
  expect(String(fetchMock.mock.lastCall?.[0])).toBe(
    "https://openrouter.ai/api/v1/chat/completions",
  );
  expect(JSON.parse(String(fetchMock.mock.lastCall?.[1]?.body)).model).toBe(id);
});

it("round-trips native cloud and local choices that share a model name", () => {
  const config = {
    responsibleUseAccepted: true,
    localModelName: "gpt-4o",
    localModelUrl: "http://127.0.0.1:1234/v1",
    openAiAPIKey: "fixture-openai-key",
    selectedModelId: "gpt-4o",
  };
  const cloud = getSavedModelForConfig(config);
  expect(
    resolveExplicitCliModel({ model: "gpt-4o", localModelName: "gpt-4o" }),
  ).toBe("gpt-4o");
  expect(cloud).toMatchObject({ id: "gpt-4o", provider: "openai" });
  expect(
    getProviderModel(cloud?.id ?? "", buildAuthConfig(config)).provider,
  ).toBe("openai.responses");
  const local = getSavedModelForConfig({
    ...config,
    selectedModelId: "local:gpt-4o",
  });
  expect(local).toMatchObject({ id: "local:gpt-4o", provider: "local" });
  expect(
    getProviderModel(local?.id ?? "", buildAuthConfig(config)).provider,
  ).toBe("openai.chat");
});

it.each([
  "fixture/previously-published",
  "openrouter:fixture/previously-published",
])("restores %s with its limits while hiding it from discovery", (id) => {
  const config = {
    responsibleUseAccepted: true,
    openRouterAPIKey: "fixture-router-key",
    selectedModelId: id,
  };
  expect(
    getAvailableModels(config).some((model) =>
      model.id.includes("previously-published"),
    ),
  ).toBe(false);
  const restored = getSavedModelForConfig(config);
  expect(restored).toMatchObject({ id, provider: "openrouter" });
  expect(getContextWindow(id)).toBe(262_144);
  expect(getMaxOutputTokens(id)).toBe(32_768);
  expect(getProviderModel(id, buildAuthConfig(config)).provider).toBe(
    "openrouter",
  );
});

it.each([
  { id: "openai/gpt-6.2-sol", context: 1_050_000, output: 128_000 },
  { id: "qwen/qwen4-max", context: 1_000_000, output: 131_072 },
])("routes $id through OpenRouter with its credential, limits, tools and reasoning", async ({
  id,
  context,
  output,
}) => {
  expect(
    getAvailableModels({
      responsibleUseAccepted: true,
      openRouterAPIKey: "fixture-key",
    }),
  ).toContainEqual(
    expect.objectContaining({
      id,
      provider: "openrouter",
      contextLength: context,
    }),
  );
  const fetchMock = vi.fn(
    async (_input: RequestInfo | URL, _init?: RequestInit) =>
      Response.json({
        id: "fixture-completion",
        created: 1,
        model: id,
        choices: [
          {
            index: 0,
            finish_reason: "tool_calls",
            message: {
              role: "assistant",
              content: null,
              tool_calls: [
                {
                  id: "fixture-call",
                  type: "function",
                  function: { name: "check", arguments: "{}" },
                },
              ],
            },
          },
        ],
        usage: { prompt_tokens: 12, completion_tokens: 8, total_tokens: 20 },
      }),
  );
  vi.stubGlobal("fetch", fetchMock);
  const result = await getProviderModel(id, {
    openRouterAPIKey: "fixture-key",
  }).doGenerate({
    prompt: [{ role: "user", content: [{ type: "text", text: "Check" }] }],
    maxOutputTokens: getMaxOutputTokens(id),
    providerOptions: buildModelReasoningOptions(id, "high"),
    tools: [
      {
        type: "function",
        name: "check",
        inputSchema: { type: "object", properties: {} },
      },
    ],
  });
  const call = fetchMock.mock.lastCall;
  if (!call) throw new Error("Expected an OpenRouter request");
  expect(String(call[0])).toBe("https://openrouter.ai/api/v1/chat/completions");
  expect(new Headers(call[1]?.headers).get("authorization")).toBe(
    "Bearer fixture-key",
  );
  expect(JSON.parse(String(call[1]?.body))).toMatchObject({
    model: id,
    max_tokens: output,
    reasoning: { effort: "high" },
    tools: [{ type: "function", function: { name: "check" } }],
  });
  expect(result.content).toContainEqual(
    expect.objectContaining({
      type: "tool-call",
      toolCallId: "fixture-call",
      toolName: "check",
      input: "{}",
    }),
  );
});

it.each([
  "openai/gpt-oss-120b",
  "local:7b",
])("keeps local model %s isolated from OpenRouter and preserves wire ID", async (localModelName) => {
  const models = getAvailableModels({
    responsibleUseAccepted: true,
    openRouterAPIKey: "fixture-key",
    localModelUrl: "http://127.0.0.1:1234/v1",
    localModelName,
  });
  const localEntry = models.find((m) => m.provider === "local");
  expect(localEntry).toEqual({
    id: `local:${localModelName}`,
    name: localModelName,
    provider: "local",
  });
  if (!localEntry) throw new Error("Expected a local model entry");
  const cliModel = resolveExplicitCliModel({
    model: localModelName,
    localModelName,
  });
  expect(cliModel).toBe(localEntry.id);

  const fetchMock = vi.fn(
    async (_input: RequestInfo | URL, _init?: RequestInit) =>
      Response.json({
        id: "local-completion",
        created: 1,
        model: localModelName,
        choices: [
          {
            index: 0,
            finish_reason: "stop",
            message: { role: "assistant", content: "ok" },
          },
        ],
        usage: { prompt_tokens: 4, completion_tokens: 2, total_tokens: 6 },
      }),
  );
  vi.stubGlobal("fetch", fetchMock);
  await getProviderModel(cliModel ?? "", {
    openRouterAPIKey: "fixture-key",
    local: { baseURL: "http://127.0.0.1:1234/v1" },
  }).doGenerate({
    prompt: [{ role: "user", content: [{ type: "text", text: "Ping" }] }],
  });
  const call = fetchMock.mock.lastCall;
  if (!call) throw new Error("Expected a local request");
  expect(String(call[0])).toBe("http://127.0.0.1:1234/v1/chat/completions");
  expect(JSON.parse(String(call[1]?.body))).toMatchObject({
    model: localModelName,
  });
});
