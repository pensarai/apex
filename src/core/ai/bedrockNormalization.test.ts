import type { LanguageModelV3Prompt } from "@ai-sdk/provider";
import type { ModelMessage } from "ai";
import { describe, expect, it } from "vitest";
import { normalizeResumeMessages } from "./ai";
import { harnessUserMessage } from "./contextManagement";
import { normalizeBedrockToolInput, sanitizeBedrockPrompt } from "./utils";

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
