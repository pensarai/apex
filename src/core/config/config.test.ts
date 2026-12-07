import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { discoverOllama } from "../ollama";
import { get, getStored, init, update } from "./config";

vi.mock("../ollama", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../ollama")>()),
  discoverOllama: vi.fn(async () => undefined),
}));

let homeDirectory: string;
const originalConcentrateAPIKey = process.env.CONCENTRATE_API_KEY;

beforeEach(() => {
  vi.stubEnv("PENSAR_CONFIG_DIR", undefined);
  homeDirectory = mkdtempSync(path.join(os.tmpdir(), "apex-config-test-"));
  vi.spyOn(os, "homedir").mockReturnValue(homeDirectory);
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  if (originalConcentrateAPIKey === undefined) {
    delete process.env.CONCENTRATE_API_KEY;
  } else {
    process.env.CONCENTRATE_API_KEY = originalConcentrateAPIKey;
  }
  rmSync(homeDirectory, { recursive: true, force: true });
});

it("isolates account credentials when the config directory is overridden", async () => {
  await update({ accessToken: "production-fixture" });
  vi.stubEnv("PENSAR_CONFIG_DIR", path.join(homeDirectory, "staging"));
  await init();
  expect((await getStored()).accessToken).toBeUndefined();
  await update({ accessToken: "staging-fixture" });
  expect((await getStored()).accessToken).toBe("staging-fixture");
  vi.stubEnv("PENSAR_CONFIG_DIR", undefined);
  expect((await getStored()).accessToken).toBe("production-fixture");
});

describe("provider environment fallbacks", () => {
  it("distinguishes saved OpenAI credentials from environment fallback without persisting environment values", async () => {
    vi.stubEnv("OPENAI_API_KEY", "fixture-env-key");
    expect((await getStored()).openAiAPIKey).toBeUndefined();
    expect((await get()).openAiAPIKey).toBe("fixture-env-key");
    await update({ openAiAPIKey: "fixture-saved-key" });
    expect((await getStored()).openAiAPIKey).toBe("fixture-saved-key");
    expect((await get()).openAiAPIKey).toBe("fixture-saved-key");
    await update({ openAiAPIKey: null });
    expect((await getStored()).openAiAPIKey).toBeNull();
    expect((await get()).openAiAPIKey).toBe("fixture-env-key");
  });
  it("loads Ollama at startup without persisting discovery or changing a manual local endpoint", async () => {
    const ollama = {
      baseURL: "http://127.0.0.1:11434",
      models: [
        {
          id: "twil:8b",
          contextLength: 32_768,
          maxOutputTokens: 4096,
          running: true,
        },
      ],
    };
    vi.mocked(discoverOllama).mockResolvedValueOnce(ollama);
    await init();
    await update({
      localModelUrl: "http://localhost:1234/v1",
      localModelName: "manual",
    });
    const loaded = await get();
    expect(loaded.ollama).toEqual(ollama);
    expect(loaded.localModelUrl).toBe("http://localhost:1234/v1");
    await update({ selectedModelId: "ollama:twil:8b", ollama });
    const persisted = JSON.parse(
      readFileSync(path.join(homeDirectory, ".pensar", "config.json"), "utf8"),
    );
    expect(persisted.ollama).toBeUndefined();
    expect(persisted.localModelName).toBe("manual");
    expect((await get()).ollama).toBeUndefined();
  });
  it("discovers a dedicated Baseten endpoint alongside a saved custom provider", async () => {
    vi.stubEnv(
      "BASETEN_BASE_URL",
      "https://model-test.api.baseten.co/deployment/example/sync/v1",
    );
    vi.stubEnv("BASETEN_API_KEY", "config-test");
    vi.stubEnv("HOONIFY_API_KEY", "");
    const saved = {
      baseUrl: "https://research.example/v1",
      models: [{ id: "manual", contextLength: 4096, maxOutputTokens: 512 }],
    };
    await init();
    await update({ customProviders: { "baseten-research": saved } });
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      Response.json({
        data: [{ id: "nyx", context_length: 262144 }],
      }),
    );
    const loaded = await get();
    expect(loaded.customProviders?.["baseten-research"]).toEqual(saved);
    expect(loaded.customProviders?.baseten?.models[0].id).toBe("nyx");
  });
  it("loads an Exa environment key and prefers a persisted key without saving the environment key", async () => {
    vi.stubEnv("EXA_API_KEY", "exa-env-key");
    expect((await get()).exaAPIKey).toBe("exa-env-key");
    await update({ selectedModelId: "test-model" });
    const persisted = JSON.parse(
      readFileSync(path.join(homeDirectory, ".pensar", "config.json"), "utf8"),
    );
    expect(persisted.exaAPIKey).toBeUndefined();

    await update({ exaAPIKey: "exa-saved-key" });
    expect((await get()).exaAPIKey).toBe("exa-saved-key");
  });

  it("loads an Inference.net environment key and prefers a persisted key", async () => {
    vi.stubEnv("INFERENCE_API_KEY", "inference-env-key");
    expect((await get()).inferenceAPIKey).toBe("inference-env-key");
    await update({ inferenceAPIKey: "inference-saved-key" });
    expect((await get()).inferenceAPIKey).toBe("inference-saved-key");
  });

  it("loads a Concentrate API key from the environment", async () => {
    process.env.CONCENTRATE_API_KEY = "sk-cn-env";

    const config = await get();

    expect(config.concentrateAPIKey).toBe("sk-cn-env");
  });

  it("discovers the live Hoonify catalog from an environment key without persisting runtime data", async () => {
    vi.stubEnv("HOONIFY_API_KEY", "config-env-key");
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      Response.json({
        object: "list",
        data: [
          {
            id: "Qwen/Qwen3.6-27B",
            object: "model",
            created: 1,
            owned_by: "hoonify",
          },
        ],
      }),
    );
    const loaded = await get();
    expect(loaded.hoonifyAPIKey).toBe("config-env-key");
    expect(loaded.hoonifyModels).toEqual([
      { id: "Qwen/Qwen3.6-27B", contextLength: 32_768, maxOutputTokens: 4096 },
    ]);
    expect(loaded.hoonifyCatalogError).toBeUndefined();
    await update({
      selectedModelId: "hoonify:Qwen/Qwen3.6-27B",
      hoonifyModels: loaded.hoonifyModels,
    });
    const persisted = JSON.parse(
      readFileSync(path.join(homeDirectory, ".pensar", "config.json"), "utf8"),
    );
    expect(persisted.hoonifyModels).toBeUndefined();
    expect(persisted.hoonifyAPIKey).toBeUndefined();
  });

  it("honors the saved Hoonify key over an environment key and discards a stale catalog", async () => {
    vi.stubEnv("HOONIFY_API_KEY", "must-not-use");
    await init();
    await update({ hoonifyAPIKey: "config-saved-key" });
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      Response.json({
        data: [{ id: "saved-model", context_window: 32_768 }],
      }),
    );
    const loaded = await get();
    expect(
      new Headers(fetchMock.mock.calls[0][1]?.headers).get("Authorization"),
    ).toBe("Bearer config-saved-key");
    expect(loaded.hoonifyModels?.[0].id).toBe("saved-model");
    await update({ hoonifyAPIKey: "changed-key" });
    fetchMock.mockResolvedValue(new Response("private error", { status: 403 }));
    const failed = await get();
    expect(failed.hoonifyModels).toBeUndefined();
    expect(failed.hoonifyCatalogError).toContain("rejected the API key");
    expect(failed.responsibleUseAccepted).toBe(false);
  });

  it("makes no catalog request when Hoonify is not configured", async () => {
    vi.stubEnv("HOONIFY_API_KEY", "");
    const fetchMock = vi.spyOn(globalThis, "fetch");
    const loaded = await get();
    expect(loaded.hoonifyModels).toBeUndefined();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("loads custom worker configuration without persisting it or its key", async () => {
    const providers = {
      research: {
        baseUrl: "https://inference.example/v1",
        apiKeyEnv: "APEX_TEST_CUSTOM_KEY",
        models: [
          { id: "test-model", contextLength: 32_000, maxOutputTokens: 4_000 },
        ],
      },
    };
    vi.stubEnv("APEX_CUSTOM_PROVIDERS", JSON.stringify(providers));
    vi.stubEnv("APEX_TEST_CUSTOM_KEY", "test-secret");
    const loaded = await get();
    expect(loaded.customProviders).toEqual(providers);
    expect(JSON.stringify(loaded)).not.toContain("test-secret");
    await update({ selectedModelId: "custom:research:test-model" });
    const persisted = JSON.parse(
      readFileSync(path.join(homeDirectory, ".pensar", "config.json"), "utf8"),
    );
    expect(persisted.customProviders).toBeUndefined();
  });

  it("validates custom providers before persisting configuration", async () => {
    await init();
    await expect(
      update({
        customProviders: { research: { baseUrl: "invalid" } } as never,
      }),
    ).rejects.toThrow("Invalid customProviders");
    expect((await get()).customProviders).toEqual({});
  });
});

it("drops retired operator settings on load and the next save", async () => {
  const dir = path.join(homeDirectory, ".pensar");
  mkdirSync(dir, { recursive: true });
  const file = path.join(dir, "config.json");
  const legacy = {
    strikeMode: true,
    lanceMode: true,
    lanceBudget: { kind: "old" },
    findingPolicy: "external",
  };
  writeFileSync(file, JSON.stringify({ ...legacy, theme: "light" }));
  const loaded = await get();
  for (const key of Object.keys(legacy)) expect(loaded).not.toHaveProperty(key);
  await update({ responsibleUseAccepted: true, ...legacy });
  expect(JSON.parse(readFileSync(file, "utf8"))).toEqual({
    theme: "light",
    responsibleUseAccepted: true,
  });
});

describe("recent model config", () => {
  it("persists model history across a fresh config load", async () => {
    await init();
    await update({ recentModelIds: ["model-b", "model-a"] });

    vi.resetModules();
    const { get: getReloadedConfig } = await import("./config");
    const reloaded = await getReloadedConfig();

    expect(reloaded.recentModelIds).toEqual(["model-b", "model-a"]);
  });
});
