import { describe, expect, it } from "vitest";
import { buildResumeArgv } from "../../tui/components/operator-dashboard/herdr-state";
import { buildAuthConfig, getProviderModel } from "../ai/utils";
import { getSavedModelForConfig } from "../providers/utils";
import { resolveExplicitCliModel } from "./model";
import { getSavedReasoning } from "./reasoning";
import { parseTuiArgs, resolveTuiModelConfig } from "./tuiArgs";

it.each([
  "openai/gpt-oss-120b",
  "openrouter:openai/gpt-oss-120b",
])("round-trips saved OpenRouter identity %s despite a matching local alias", (modelId) => {
  const config = {
    responsibleUseAccepted: true,
    openRouterAPIKey: "fixture-router-key",
    localModelName: modelId,
    localModelUrl: "http://127.0.0.1:1234/v1",
    selectedModelId: `local:${modelId}`,
    modelSelectionVersion: 1 as const,
    modelReasoning: { "openai/gpt-oss-120b": "high" as const },
  };
  const argv = buildResumeArgv("ses_fixture", modelId, false);
  const options = parseTuiArgs(argv.slice(1));
  expect(options.restoredModelId).toBe("openrouter:openai/gpt-oss-120b");
  const restored = resolveTuiModelConfig(options, config);
  expect(getSavedReasoning(restored.selectedModelId ?? "", restored)).toBe(
    "high",
  );
  expect(getSavedModelForConfig(restored)?.provider).toBe("openrouter");
  expect(
    getProviderModel(restored.selectedModelId ?? "", buildAuthConfig(config))
      .provider,
  ).toBe("openrouter");
});

it.each([
  "--model",
  "--model-id",
])("opens an offline Ollama session through %s without inference readiness checks", (flag) => {
  const modelId = "ollama:llama3:8b";
  const config = resolveTuiModelConfig(
    parseTuiArgs(["--resume", "ses_fixture", flag, modelId]),
    { responsibleUseAccepted: true },
  );
  expect(getSavedModelForConfig(config)).toMatchObject({
    id: modelId,
    provider: "ollama",
  });
  expect(() => resolveExplicitCliModel({ model: modelId })).toThrow(
    "Start Ollama",
  );
});

describe("parseTuiArgs", () => {
  it("opens the home screen without a resume request", () => {
    expect(parseTuiArgs([])).toEqual({});
  });

  it("resumes an exact session without changing its saved settings", () => {
    expect(parseTuiArgs(["--resume", "ses_abc123"])).toEqual({
      sessionId: "ses_abc123",
    });
  });

  it("preserves a provider-qualified model selection", () => {
    const args = [
      "--resume",
      "ses_abc123",
      "--model",
      "custom:local:model/name",
    ];
    expect(parseTuiArgs(args)).toEqual({
      sessionId: "ses_abc123",
      modelId: "custom:local:model/name",
    });
    expect(args).toHaveLength(4);
  });

  it("accepts the prefixed IDs used by benchmark sessions", () => {
    expect(parseTuiArgs(["--resume", "benchmark-XBEN-ses_abc123"])).toEqual({
      sessionId: "benchmark-XBEN-ses_abc123",
    });
  });

  it.each([
    ["--resume"],
    ["--resume", ""],
    ["--resume", "--model"],
    ["--resume", "ses_../other"],
    ["--resume", "ses_..\\other"],
    ["--resume", "ses_name\n"],
    ["--resume", "/tmp/session"],
  ])("rejects missing or unsafe session IDs: %j", (...args) => {
    expect(() => parseTuiArgs(args)).toThrow("saved session ID");
  });

  it.each([
    ["--resume", "ses_abc", "--model"],
    ["--resume", "ses_abc", "--model", ""],
    ["--resume", "ses_abc", "--model", "--help"],
    ["--resume", "ses_abc", "--model-id"],
    ["--resume", "ses_abc", "--model-id", ""],
    ["--resume", "ses_abc", "--model-id", "x", "--model", "y"],
    ["--resume", "ses_abc", "--model", "m", "--model", "n"],
    ["--resume", "ses_abc", "-p", "new task"],
    ["--resume", "ses_abc", "--auto"],
    ["pentest", "--resume", "ses_abc"],
  ])("rejects malformed or conflicting resume options: %j", (...args) => {
    expect(() => parseTuiArgs(args)).toThrow("Use pensar --resume");
  });
});
