import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { createResponseTool } from "./response";

describe("response semantic validation", () => {
  it("keeps the run open on feedback and captures only the corrected response", async () => {
    const capture = vi.fn();
    const response = createResponseTool(
      z.object({ impact: z.string().optional() }),
      capture,
      (value) =>
        (value as { impact?: string }).impact
          ? undefined
          : "Assess impact using the investigation.",
    );
    const context = { toolCallId: "response", messages: [] };
    await expect(response.execute?.({ result: {} }, context)).resolves.toEqual({
      success: false,
      message: "Assess impact using the investigation.",
    });
    expect(capture).not.toHaveBeenCalled();
    await expect(
      response.execute?.(
        { result: { impact: "Checkout connections will end." } },
        context,
      ),
    ).resolves.toMatchObject({ success: true });
    expect(capture).toHaveBeenCalledOnce();
    expect(capture).toHaveBeenCalledWith(
      {
        impact: "Checkout connections will end.",
      },
      context,
    );
  });
  it("preserves response behavior for agents without semantic validation", async () => {
    const capture = vi.fn();
    const response = createResponseTool(
      z.object({ answer: z.string() }),
      capture,
    );
    await response.execute?.(
      { result: { answer: "Done" } },
      { toolCallId: "response", messages: [] },
    );
    expect(capture).toHaveBeenCalledWith(
      { answer: "Done" },
      { toolCallId: "response", messages: [] },
    );
  });
});
