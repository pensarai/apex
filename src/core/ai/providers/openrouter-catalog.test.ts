import { afterEach, expect, it, vi } from "vitest";
import { getAvailableModels } from "../../providers/utils";
import { getMaxOutputTokens } from "../models";
import { buildModelReasoningOptions } from "../reasoning";
import { getProviderModel } from "../utils";

afterEach(() => vi.unstubAllGlobals());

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
  await getProviderModel(localEntry.id, {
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
