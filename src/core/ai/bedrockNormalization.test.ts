import type { LanguageModelV3Prompt } from "@ai-sdk/provider";
import type { ModelMessage } from "ai";
import { describe, expect, it, vi } from "vitest";
import { normalizeResumeMessages } from "./ai";
import { harnessUserMessage } from "./contextManagement";
import {
  getProviderModel,
  hoistBedrockToolResultImages,
  normalizeBedrockToolInput,
  sanitizeBedrockPrompt,
} from "./utils";

describe("normalizeResumeMessages", () => {
  it("strips trailing empty assistant messages", () => {
    const messages: ModelMessage[] = [
      { role: "user", content: "map the attack surface" },
      { role: "assistant", content: "   " },
      { role: "assistant", content: [{ type: "text", text: "" }] },
    ];

    expect(normalizeResumeMessages(messages)).toEqual([
      { role: "user", content: "map the attack surface" },
    ]);
  });

  it("appends a user continuation turn when resume history ends on a text assistant message", () => {
    const messages: ModelMessage[] = [
      { role: "user", content: "map the attack surface" },
      { role: "assistant", content: "Inspecting routes now." },
    ];

    expect(normalizeResumeMessages(messages)).toEqual([
      { role: "user", content: "map the attack surface" },
      { role: "assistant", content: "Inspecting routes now." },
      harnessUserMessage("Continue."),
    ]);
  });

  it("leaves a trailing assistant message with tool-call parts untouched", () => {
    const messages: ModelMessage[] = [
      { role: "user", content: "inspect routes" },
      {
        role: "assistant",
        content: [
          {
            type: "tool-call",
            toolCallId: "tc-1",
            toolName: "read_file",
            input: { path: "src/index.ts" },
          },
        ],
      },
    ];

    expect(normalizeResumeMessages(messages)).toBe(messages);
  });

  it("returns the original array reference when history already ends on a user or tool message", () => {
    const userTail: ModelMessage[] = [{ role: "user", content: "hello" }];
    expect(normalizeResumeMessages(userTail)).toBe(userTail);

    const toolTail: ModelMessage[] = [
      { role: "user", content: "inspect" },
      {
        role: "assistant",
        content: [
          {
            type: "tool-call",
            toolCallId: "tc-1",
            toolName: "read_file",
            input: { path: "a.ts" },
          },
        ],
      },
      {
        role: "tool",
        content: [
          {
            type: "tool-result",
            toolCallId: "tc-1",
            toolName: "read_file",
            output: { type: "text", value: "ok" },
          },
        ],
      },
    ];
    expect(normalizeResumeMessages(toolTail)).toBe(toolTail);
  });
});

describe("normalizeBedrockToolInput & sanitizeBedrockPrompt", () => {
  it("keeps plain objects unchanged", () => {
    const input = { path: "src/app.ts" };
    expect(normalizeBedrockToolInput(input)).toBe(input);
  });

  it("parses valid JSON object strings", () => {
    expect(normalizeBedrockToolInput('{"query":"bedrock"}')).toEqual({
      query: "bedrock",
    });
  });

  it("wraps malformed JSON strings, arrays, primitives, and null in rawInvalidInput", () => {
    expect(normalizeBedrockToolInput("{not valid json")).toEqual({
      rawInvalidInput: "{not valid json",
    });
    expect(normalizeBedrockToolInput('["a","b"]')).toEqual({
      rawInvalidInput: '["a","b"]',
    });
    expect(normalizeBedrockToolInput(["a", "b"])).toEqual({
      rawInvalidInput: ["a", "b"],
    });
    expect(normalizeBedrockToolInput(null)).toEqual({
      rawInvalidInput: null,
    });
    expect(normalizeBedrockToolInput(42)).toEqual({
      rawInvalidInput: 42,
    });
  });

  it("returns the same prompt reference when all tool-call inputs are already plain objects", () => {
    const prompt: LanguageModelV3Prompt = [
      { role: "user", content: [{ type: "text", text: "hi" }] },
      {
        role: "assistant",
        content: [
          {
            type: "tool-call",
            toolCallId: "tc-1",
            toolName: "search",
            input: { query: "ok" },
          },
        ],
      },
    ];

    expect(sanitizeBedrockPrompt(prompt)).toBe(prompt);
  });

  it("sanitizes non-object tool-call inputs in assistant messages without mutating other parts", () => {
    const prompt: LanguageModelV3Prompt = [
      { role: "user", content: [{ type: "text", text: "run scan" }] },
      {
        role: "assistant",
        content: [
          { type: "text", text: "Calling tool" },
          {
            type: "tool-call",
            toolCallId: "tc-json",
            toolName: "http_request",
            input: '{"url":"https://example.com"}',
          },
          {
            type: "tool-call",
            toolCallId: "tc-bad",
            toolName: "http_request",
            input: "{broken",
          },
        ],
      },
    ];

    const sanitized = sanitizeBedrockPrompt(prompt);
    expect(sanitized).not.toBe(prompt);
    const assistant = sanitized[1];
    expect(assistant?.role).toBe("assistant");
    if (assistant?.role === "assistant") {
      expect(assistant.content).toEqual([
        { type: "text", text: "Calling tool" },
        {
          type: "tool-call",
          toolCallId: "tc-json",
          toolName: "http_request",
          input: { url: "https://example.com" },
        },
        {
          type: "tool-call",
          toolCallId: "tc-bad",
          toolName: "http_request",
          input: { rawInvalidInput: "{broken" },
        },
      ]);
    }
  });
});

describe("hoistBedrockToolResultImages", () => {
  it("returns the same prompt reference when no tool-result images exist", () => {
    const prompt: LanguageModelV3Prompt = [
      { role: "user", content: [{ type: "text", text: "hi" }] },
      {
        role: "tool",
        content: [
          {
            type: "tool-result",
            toolCallId: "tc-1",
            toolName: "execute_command",
            output: { type: "text", value: "ok" },
          },
        ],
      },
    ];

    expect(hoistBedrockToolResultImages(prompt)).toBe(prompt);
  });

  it("hoists image-data-only tool results into a trailing user message with a text stub", () => {
    const prompt: LanguageModelV3Prompt = [
      {
        role: "tool",
        providerOptions: { bedrock: { cachePoint: { type: "default" } } },
        content: [
          {
            type: "tool-result",
            toolCallId: "tc-shot",
            toolName: "computer_use",
            output: {
              type: "content",
              value: [
                {
                  type: "image-data",
                  data: "AAAA",
                  mediaType: "image/png",
                },
              ],
            },
          },
        ],
      },
    ];

    const hoisted = hoistBedrockToolResultImages(prompt);
    expect(hoisted).toEqual([
      {
        role: "tool",
        content: [
          {
            type: "tool-result",
            toolCallId: "tc-shot",
            toolName: "computer_use",
            output: {
              type: "content",
              value: [
                {
                  type: "text",
                  text: "Image attached in following user content.",
                },
              ],
            },
          },
        ],
      },
      {
        role: "user",
        providerOptions: { bedrock: { cachePoint: { type: "default" } } },
        content: [
          {
            type: "text",
            text: "Image from computer_use (toolCallId=tc-shot):",
          },
          {
            type: "file",
            mediaType: "image/png",
            data: "AAAA",
          },
        ],
      },
    ]);
  });

  it("preserves sibling text and non-image file-data while hoisting image parts across parallel calls", () => {
    const prompt: LanguageModelV3Prompt = [
      {
        role: "tool",
        content: [
          {
            type: "tool-result",
            toolCallId: "tc-ios",
            toolName: "ios_screenshot",
            output: {
              type: "content",
              value: [
                { type: "text", text: "iOS simulator screenshot (123 bytes)" },
                { type: "image-data", data: "IOSPNG", mediaType: "image/png" },
                {
                  type: "file-data",
                  data: "PDFDATA",
                  mediaType: "application/pdf",
                  filename: "report.pdf",
                },
              ],
            },
          },
          {
            type: "tool-result",
            toolCallId: "tc-and",
            toolName: "android_screenshot",
            output: {
              type: "content",
              value: [
                {
                  type: "file-data",
                  data: "ANDJPG",
                  mediaType: "image/jpeg",
                  filename: "screen.jpg",
                },
              ],
            },
          },
        ],
      },
    ];

    const hoisted = hoistBedrockToolResultImages(prompt);
    expect(hoisted).toEqual([
      {
        role: "tool",
        content: [
          {
            type: "tool-result",
            toolCallId: "tc-ios",
            toolName: "ios_screenshot",
            output: {
              type: "content",
              value: [
                { type: "text", text: "iOS simulator screenshot (123 bytes)" },
                {
                  type: "file-data",
                  data: "PDFDATA",
                  mediaType: "application/pdf",
                  filename: "report.pdf",
                },
              ],
            },
          },
          {
            type: "tool-result",
            toolCallId: "tc-and",
            toolName: "android_screenshot",
            output: {
              type: "content",
              value: [
                {
                  type: "text",
                  text: "Image attached in following user content.",
                },
              ],
            },
          },
        ],
      },
      {
        role: "user",
        content: [
          {
            type: "text",
            text: "Image from ios_screenshot (toolCallId=tc-ios):",
          },
          {
            type: "file",
            mediaType: "image/png",
            data: "IOSPNG",
          },
          {
            type: "text",
            text: "Image from android_screenshot (toolCallId=tc-and):",
          },
          {
            type: "file",
            mediaType: "image/jpeg",
            data: "ANDJPG",
            filename: "screen.jpg",
          },
        ],
      },
    ]);
  });

  it("wires Bedrock GLM 5.4 to hoist tool-result images into sibling Converse user blocks while keeping Claude native", async () => {
    const capturedBodies: Record<string, unknown>[] = [];
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (_input, init) => {
        capturedBodies.push(JSON.parse(String(init?.body ?? "{}")));
        return new Response(
          JSON.stringify({
            output: {
              message: { role: "assistant", content: [{ text: "ok" }] },
            },
            stopReason: "end_turn",
            usage: { inputTokens: 1, outputTokens: 1, totalTokens: 2 },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      });

    try {
      const prompt: LanguageModelV3Prompt = [
        { role: "user", content: [{ type: "text", text: "screenshot" }] },
        {
          role: "assistant",
          content: [
            {
              type: "tool-call",
              toolCallId: "tc-1",
              toolName: "computer_use",
              input: { action: "screenshot" },
            },
          ],
        },
        {
          role: "tool",
          content: [
            {
              type: "tool-result",
              toolCallId: "tc-1",
              toolName: "computer_use",
              output: {
                type: "content",
                value: [
                  {
                    type: "image-data",
                    data: "iVBORw0KGgo=",
                    mediaType: "image/png",
                  },
                ],
              },
            },
          ],
        },
      ];
      const auth = {
        bedrock: { apiKey: "test-bedrock-key", region: "us-east-1" },
      };
      const callOpts = {
        prompt,
        tools: [
          {
            type: "function" as const,
            name: "computer_use",
            description: "desktop",
            inputSchema: { type: "object" as const, properties: {} },
          },
        ],
      };

      const glmModel = getProviderModel("global.zai.glm-5.4", auth);
      await glmModel.doGenerate(callOpts);

      const claudeModel = getProviderModel(
        "global.anthropic.claude-opus-4-6-v1",
        auth,
      );
      await claudeModel.doGenerate(callOpts);

      const glmMessages = capturedBodies[0]?.messages as Array<{
        role: string;
        content: Array<Record<string, unknown>>;
      }>;
      const glmLastUser = glmMessages[glmMessages.length - 1];
      expect(glmLastUser?.role).toBe("user");
      expect(glmLastUser?.content).toEqual([
        {
          toolResult: {
            toolUseId: "tc-1",
            content: [{ text: "Image attached in following user content." }],
          },
        },
        { text: "Image from computer_use (toolCallId=tc-1):" },
        {
          image: {
            format: "png",
            source: { bytes: "iVBORw0KGgo=" },
          },
        },
      ]);

      const claudeMessages = capturedBodies[1]?.messages as Array<{
        role: string;
        content: Array<Record<string, unknown>>;
      }>;
      const claudeLastUser = claudeMessages[claudeMessages.length - 1];
      expect(claudeLastUser?.content).toEqual([
        {
          toolResult: {
            toolUseId: "tc-1",
            content: [
              {
                image: {
                  format: "png",
                  source: { bytes: "iVBORw0KGgo=" },
                },
              },
            ],
          },
        },
      ]);
    } finally {
      fetchSpy.mockRestore();
    }
  });
});
