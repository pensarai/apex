import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { asSchema, jsonSchema, type ModelMessage, type ToolSet } from "ai";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import { TOOL_OUTPUT_MAX_BYTES } from "../tools/toolOutput";
import {
  estimateMessageTokens,
  estimateTokens,
  estimateToolsOverheadTokens,
  fitMessagesToContext,
  prepareToolResults,
  splitResumeHistory,
  truncateWithMarker,
} from "./contextManagement";

function makeAssistantWithToolResult(
  toolName: string,
  resultText: string,
  toolCallId = `${toolName}-${Math.random().toString(36).slice(2, 8)}`,
): ModelMessage[] {
  return [
    {
      role: "assistant",
      content: [
        {
          type: "tool-call",
          toolCallId,
          toolName,
          input: {},
        },
      ],
    },
    {
      role: "tool",
      content: [
        {
          type: "tool-result",
          toolCallId,
          toolName,
          output: { type: "text", value: resultText },
        },
      ],
    },
  ] as unknown as ModelMessage[];
}

describe("estimateTokens", () => {
  it("returns 0 for empty input", () => {
    expect(estimateTokens("")).toBe(0);
  });

  it("scales linearly with chars/4", () => {
    expect(estimateTokens("a".repeat(100))).toBe(25);
    expect(estimateTokens("a".repeat(1000))).toBe(250);
  });
});

describe("estimateMessageTokens", () => {
  it("counts string content", () => {
    const msgs: ModelMessage[] = [
      { role: "user", content: "x".repeat(400) },
    ] as unknown as ModelMessage[];
    // 400 chars + 8 structural overhead = 408 chars / 4 = 102 tokens.
    expect(estimateMessageTokens(msgs)).toBe(102);
  });

  it("counts tool-result text in array content", () => {
    const msgs = makeAssistantWithToolResult("http_request", "x".repeat(4_000));
    // Just sanity: should be on the order of 1K tokens, not zero.
    expect(estimateMessageTokens(msgs)).toBeGreaterThan(900);
  });
});

describe("estimateToolsOverheadTokens", () => {
  it("counts the provider JSON schema rather than Zod implementation fields", async () => {
    const schema = z.object({
      value: z.string().describe("A requested value"),
    });
    const wire = await asSchema(schema).jsonSchema;
    const expected = Math.ceil(
      ("read".length + "Read a value".length + JSON.stringify(wire).length) / 4,
    );
    expect(
      estimateToolsOverheadTokens({
        read: { description: "Read a value", inputSchema: schema },
      }),
    ).toBe(expected);
    expect(
      estimateToolsOverheadTokens({
        read: { description: "Read a value", inputSchema: jsonSchema(wire) },
      }),
    ).toBe(expected);
  });

  it("returns 0 when no tools provided", () => {
    expect(estimateToolsOverheadTokens(undefined)).toBe(0);
  });

  it("scales with tool description + schema size", () => {
    const tools: ToolSet = {
      tiny: {
        description: "x",
        inputSchema: z.object({ a: z.string() }),
      } as unknown as ToolSet[string],
      huge: {
        description: "x".repeat(2_000),
        inputSchema: z.object({ b: z.string().describe("y".repeat(2_000)) }),
      } as unknown as ToolSet[string],
    };
    const tokens = estimateToolsOverheadTokens(tools);
    // Should reflect the multi-thousand-char `huge` tool, not be a tiny constant.
    expect(tokens).toBeGreaterThan(500);
  });
});

describe("truncateWithMarker", () => {
  it("returns input unchanged when text fits", () => {
    expect(truncateWithMarker("hi", 10)).toBe("hi");
    expect(truncateWithMarker("hi", 10, "label")).toBe("hi");
  });

  it("treats `max` as a strict upper bound — labeled marker", () => {
    // Pinning the hard-cap contract that auxiliary-LLM input caps
    // (MAX_TOOL_INPUT_CHARS, MAX_SCHEMA_CHARS, etc.) rely on. Soft caps
    // would silently inflate budgets by ~30 chars per call.
    const out = truncateWithMarker("x".repeat(10_000), 100, "schema");
    expect(out.length).toBeLessThanOrEqual(100);
    expect(out).toMatch(/…\[schema truncated\]$/);
  });

  it("treats `max` as a strict upper bound — unlabeled marker", () => {
    const out = truncateWithMarker("x".repeat(10_000), 100);
    expect(out.length).toBeLessThanOrEqual(100);
    expect(out).toMatch(/…\[truncated \d+ chars\]$/);
  });

  it("dropped-char count reflects sliceLen (post-reservation), not max", () => {
    // sliceLen = max - widestMarker.length, so dropped = text.length - sliceLen
    // — strictly more chars are dropped than `text.length - max`. Pin the
    // exact relationship so future regressions are loud.
    const text = "x".repeat(10_000);
    const out = truncateWithMarker(text, 100);
    const m = out.match(/…\[truncated (\d+) chars\]$/);
    expect(m).not.toBeNull();
    const dropped = Number(m?.[1]);
    // sliceLen is at most ~75 (100 - widestMarker(~25)), so dropped ≥ 9925.
    expect(dropped).toBeGreaterThanOrEqual(10_000 - 100);
    expect(dropped).toBeLessThan(10_000);
  });

  it("degenerate max < marker length still returns just the marker", () => {
    // Better signal than a ~5-char head with no marker.
    const out = truncateWithMarker("x".repeat(100), 5);
    expect(out).toContain("truncated");
  });
});

function resultValues(messages: ModelMessage[]): string[] {
  return messages.flatMap((message) =>
    Array.isArray(message.content)
      ? (message.content as Array<Record<string, unknown>>)
          .filter((part) => part.type === "tool-result")
          .map((part) => (part.output as { value: string }).value)
      : [],
  );
}

describe("prepareToolResults", () => {
  it("keeps the status at the end of an oversized browser_evaluate result and says how to read the rest", () => {
    const sessionPath = mkdtempSync(join(tmpdir(), "tool-bound-"));
    const echoed = `fetch("/api/sessions/watch?sessionId=other");\n${"// probe\n".repeat(8_000)}`;
    const output = JSON.stringify({
      success: true,
      script: echoed,
      result: 'other -> 404 {"error":"No accessible sessions found"}',
    });
    const [value] = resultValues(
      prepareToolResults(
        makeAssistantWithToolResult("browser_evaluate", output),
        {
          maxBytes: TOOL_OUTPUT_MAX_BYTES,
          sessionPath,
        },
      ),
    );
    expect(Buffer.byteLength(value!)).toBeLessThanOrEqual(50 * 1024);
    expect(value).toContain("No accessible sessions found");
    expect(value).toMatch(
      /Full output saved as tool-output:[0-9a-f-]{36}\. Read the omitted part with read_file .* or search it with grep before drawing conclusions/,
    );
  });

  it("leaves results within the limits untouched", () => {
    const sessionPath = mkdtempSync(join(tmpdir(), "tool-bound-small-"));
    const msgs = makeAssistantWithToolResult(
      "http_request",
      "x".repeat(40_000),
    );
    expect(
      prepareToolResults(msgs, {
        maxBytes: TOOL_OUTPUT_MAX_BYTES,
        sessionPath,
      }),
    ).toBe(msgs);
  });
});

describe("append-only history", () => {
  function step(i: number, size: number): ModelMessage[] {
    return makeAssistantWithToolResult(
      "http_request",
      `${i}`.repeat(size),
      `c${i}`,
    );
  }

  it("never changes a message once it has been sent", () => {
    const sessionPath = mkdtempSync(join(tmpdir(), "append-only-"));
    const cleared = new Set<string>();
    const opts = {
      contextWindow: 60_000,
      maxOutputTokens: 4_000,
      overheadTokens: 0,
      safetyMarginTokens: 0,
      sessionPath,
      clearedToolResults: cleared,
    };
    let raw: ModelMessage[] = [{ role: "user", content: "start" }];
    let sent: ModelMessage[] = [];
    let rewrites = 0;
    for (let i = 0; i < 40; i++) {
      // Every few steps a result is over the per-result limit.
      raw = [...raw, ...step(i, i % 5 === 0 ? 80_000 : 6_000)];
      const fitted = fitMessagesToContext(raw, opts);
      expect(fitted.fitsBudget).toBe(true);
      const prefixChanged =
        JSON.stringify(fitted.messages.slice(0, sent.length)) !==
        JSON.stringify(sent);
      if (prefixChanged) rewrites++;
      sent = fitted.messages;
    }
    // Only a batch clear rewrites earlier messages, and batches are rare.
    expect(cleared.size).toBeGreaterThan(0);
    expect(rewrites).toBeLessThanOrEqual(Math.ceil(40 / 5));
    expect(rewrites).toBeGreaterThan(0);
  });

  it("does not rewrite anything while history fits", () => {
    const sessionPath = mkdtempSync(join(tmpdir(), "append-only-fits-"));
    let raw: ModelMessage[] = [{ role: "user", content: "start" }];
    let sent: ModelMessage[] = [];
    for (let i = 0; i < 10; i++) {
      raw = [...raw, ...step(i, i % 2 ? 80_000 : 2_000)];
      const fitted = fitMessagesToContext(raw, {
        contextWindow: 1_000_000,
        maxOutputTokens: 32_000,
        sessionPath,
      });
      expect(fitted.messages.slice(0, sent.length)).toEqual(sent);
      sent = fitted.messages;
    }
  });
});

describe("image results", () => {
  it("leaves an image over the text limit as an image", () => {
    const sessionPath = mkdtempSync(join(tmpdir(), "tool-bound-image-"));
    const msgs = [
      {
        role: "tool",
        content: [
          {
            type: "tool-result",
            toolCallId: "shot",
            toolName: "computer_screenshot",
            output: {
              type: "content",
              value: [
                {
                  type: "media",
                  data: "A".repeat(200_000),
                  mediaType: "image/png",
                },
              ],
            },
          },
        ],
      },
    ] as unknown as ModelMessage[];
    expect(
      prepareToolResults(msgs, {
        maxBytes: TOOL_OUTPUT_MAX_BYTES,
        sessionPath,
      }),
    ).toBe(msgs);
  });
});

describe("image token estimate", () => {
  it("counts a screenshot at its image cost, not its base64 length", () => {
    const screenshot = [
      {
        role: "tool",
        content: [
          {
            type: "tool-result",
            toolCallId: "shot",
            toolName: "computer_use",
            output: {
              type: "content",
              value: [
                { type: "text", text: "Screenshot taken." },
                {
                  type: "image-data",
                  data: "A".repeat(2_000_000),
                  mediaType: "image/png",
                },
              ],
            },
          },
        ],
      },
    ] as unknown as ModelMessage[];
    expect(estimateMessageTokens(screenshot)).toBeLessThan(2_000);
  });
});

describe("image byte budget", () => {
  function screenshots(count: number): ModelMessage[] {
    return Array.from({ length: count }, (_, i) => [
      {
        role: "assistant",
        content: [
          {
            type: "tool-call",
            toolCallId: `shot${i}`,
            toolName: "computer_use",
            input: {},
          },
        ],
      },
      {
        role: "tool",
        content: [
          {
            type: "tool-result",
            toolCallId: `shot${i}`,
            toolName: "computer_use",
            output: {
              type: "content",
              value: [
                {
                  type: "image-data",
                  data: "A".repeat(2_000_000),
                  mediaType: "image/png",
                },
              ],
            },
          },
        ],
      },
    ]).flat() as unknown as ModelMessage[];
  }
  const opts = { contextWindow: 200_000, maxOutputTokens: 32_000 };

  it("clears the oldest screenshots in one batch once images pass the request size budget", () => {
    const cleared = new Set<string>();
    const fitted = fitMessagesToContext(
      [{ role: "user", content: "start" }, ...screenshots(12)],
      { ...opts, clearedToolResults: cleared },
    );
    expect(fitted.fitsBudget).toBe(true);
    // 24 MB of images down to under half of the 8 MiB budget; the unread one stays.
    expect([...cleared]).toEqual([
      "shot0",
      "shot1",
      "shot2",
      "shot3",
      "shot4",
      "shot5",
      "shot6",
      "shot7",
      "shot8",
      "shot9",
    ]);
    const kept = JSON.stringify(fitted.messages).match(/"image-data"/g) ?? [];
    expect(kept).toHaveLength(2);
    // A cleared screenshot is not offered back as a text reference.
    const notice = JSON.stringify(fitted.messages);
    expect(notice).toContain("can no longer be viewed; take a new screenshot");
    expect(notice).not.toContain("tool-output:");
  });

  it("keeps screenshots within the budget as images", () => {
    const messages = [
      { role: "user", content: "start" } as ModelMessage,
      ...screenshots(3),
    ];
    expect(fitMessagesToContext(messages, opts).messages).toBe(messages);
  });
});

describe("unread step after compaction", () => {
  it("replays the unread results even when a notice follows them", () => {
    const old = makeAssistantWithToolResult(
      "http_request",
      "o".repeat(40_000),
      "old",
    );
    const unread = makeAssistantWithToolResult(
      "http_request",
      "200 OK",
      "unread",
    );
    const notice: ModelMessage = {
      role: "user",
      content: "Background job finished.",
    };
    const messages: ModelMessage[] = [
      { role: "user", content: "start" },
      ...old,
      ...unread,
      notice,
    ];
    const split = splitResumeHistory(messages);
    expect(split.pinned).toEqual([...unread, notice]);
    expect(split.pinnedToolCallIds).toEqual(["unread"]);
  });

  it("summarizes the last step when it is most of the history", () => {
    const messages: ModelMessage[] = [
      { role: "user", content: "start" },
      ...makeAssistantWithToolResult("http_request", "n".repeat(40_000), "big"),
    ];
    expect(splitResumeHistory(messages).pinned).toEqual([]);
  });
});

describe("batch clearing", () => {
  it("clears at least a quarter of the budget, oldest first, and keeps the unread result", () => {
    const sessionPath = mkdtempSync(join(tmpdir(), "batch-clear-"));
    const msgs: ModelMessage[] = [
      { role: "user", content: "start" },
      ...Array.from({ length: 10 }, (_, i) =>
        makeAssistantWithToolResult(
          "http_request",
          "o".repeat(8_000),
          `old${i}`,
        ),
      ).flat(),
      ...makeAssistantWithToolResult(
        "browser_evaluate",
        "n".repeat(8_000),
        "newest",
      ),
    ];
    const opts = {
      contextWindow: 0,
      maxOutputTokens: 0,
      overheadTokens: 0,
      safetyMarginTokens: 0,
      sessionPath,
    };
    // One token over budget.
    const budget = estimateMessageTokens(msgs) - 1;
    const cleared = new Set<string>();
    const fitted = fitMessagesToContext(msgs, {
      ...opts,
      contextWindow: budget,
      clearedToolResults: cleared,
    });
    expect(fitted.fitsBudget).toBe(true);
    expect(budget - fitted.estimatedInputTokens).toBeGreaterThanOrEqual(
      Math.ceil(budget * 0.25) - 1,
    );
    expect([...cleared]).toEqual(["old0", "old1", "old2"]);
    const values = resultValues(fitted.messages);
    expect(values[0]).toMatch(
      /^\[Earlier http_request result cleared to free context\. Full output saved as tool-output:/,
    );
    expect(values.at(-1)).toBe("n".repeat(8_000));
  });

  it("escalates instead of clearing the result the model has not read", () => {
    const sessionPath = mkdtempSync(join(tmpdir(), "batch-clear-unread-"));
    const msgs: ModelMessage[] = [
      { role: "user", content: "start" },
      ...makeAssistantWithToolResult(
        "http_request",
        "n".repeat(40_000),
        "newest",
      ),
    ];
    const cleared = new Set<string>();
    const fitted = fitMessagesToContext(msgs, {
      contextWindow: 200_000,
      maxOutputTokens: 195_000,
      resultMaxBytes: TOOL_OUTPUT_MAX_BYTES,
      overheadTokens: 0,
      safetyMarginTokens: 0,
      sessionPath,
      clearedToolResults: cleared,
    });
    expect(fitted.fitsBudget).toBe(false);
    expect(cleared.size).toBe(0);
    expect(resultValues(fitted.messages)).toEqual(["n".repeat(40_000)]);
  });
});

describe("fitMessagesToContext", () => {
  it("returns input array when messages already fit", () => {
    const msgs: ModelMessage[] = [
      { role: "user", content: "hello" },
    ] as unknown as ModelMessage[];

    const result = fitMessagesToContext(msgs, {
      contextWindow: 200_000,
      maxOutputTokens: 64_000,
    });

    expect(result.modified).toBe(false);
    expect(result.fitsBudget).toBe(true);
    expect(result.messages).toBe(msgs);
  });

  it("returns fitsBudget=false when budget is non-positive", () => {
    const msgs: ModelMessage[] = [
      { role: "user", content: "hello" },
    ] as unknown as ModelMessage[];

    const result = fitMessagesToContext(msgs, {
      contextWindow: 1_000,
      maxOutputTokens: 1_000,
    });

    expect(result.fitsBudget).toBe(false);
  });

  it("bounds a tool result over the per-result limit", () => {
    const sessionPath = mkdtempSync(join(tmpdir(), "fit-ctx-"));
    const msgs = makeAssistantWithToolResult(
      "http_request",
      "x".repeat(250_000),
    );

    const result = fitMessagesToContext(msgs, {
      contextWindow: 100_000,
      maxOutputTokens: 50_000,
      overheadTokens: 0,
      safetyMarginTokens: 0,
      sessionPath,
    });

    expect(result.modified).toBe(true);
    expect(result.estimatedInputTokens).toBeLessThan(60_000);
  });

  it("derives overhead from `tools` when overheadTokens is not set", () => {
    const tinyTools: ToolSet = {
      a: {
        description: "x",
        inputSchema: z.object({ a: z.string() }),
      } as unknown as ToolSet[string],
    };
    const heavyTools: ToolSet = Object.fromEntries(
      Array.from({ length: 20 }, (_, i) => [
        `tool_${i}`,
        {
          description: "x".repeat(1_500),
          inputSchema: z.object({
            arg: z.string().describe("y".repeat(1_500)),
          }),
        } as unknown as ToolSet[string],
      ]),
    );

    const msgs: ModelMessage[] = [
      { role: "user", content: "x".repeat(400_000) },
    ] as unknown as ModelMessage[];

    const tinyResult = fitMessagesToContext(msgs, {
      contextWindow: 200_000,
      maxOutputTokens: 64_000,
      tools: tinyTools,
    });
    const heavyResult = fitMessagesToContext(msgs, {
      contextWindow: 200_000,
      maxOutputTokens: 64_000,
      tools: heavyTools,
    });

    // Heavier tool surface ⇒ tighter messages budget.
    expect(heavyResult.estimatedInputTokens).toBeLessThanOrEqual(
      tinyResult.estimatedInputTokens,
    );
  });
});
