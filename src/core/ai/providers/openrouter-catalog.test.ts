import { afterEach, expect, it, vi } from "vitest";
import { getAvailableModels } from "../../providers/utils";
import { getMaxOutputTokens } from "../models";
import { buildModelReasoningOptions } from "../reasoning";
import { getProviderModel } from "../utils";

afterEach(() => vi.unstubAllGlobals());

it.each([
  { id: "openai/gpt-6.2-sol", context: 1_050_000, output: 128_000 },
  { id: "qwen/qwen4-35b-a3b", context: 1_000_000, output: 131_072 },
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
