import { describe, expect, it } from "vitest";
import { normalizeJudgeResult } from "./decision";

const journaled = {
  findingType: "vulnerability" as const,
  confidence: 0.9,
  reasoning: "Synthetic legacy answer.",
  concerns: [],
};

describe("normalizeJudgeResult", () => {
  it.each([
    [true, "confirmed"],
    [false, "contradicted"],
  ] as const)("decodes a journaled answer with only valid: %s as %s", (valid, decision) => {
    const result = normalizeJudgeResult({ ...journaled, valid });

    expect(result.decision).toBe(decision);
    expect(result).not.toHaveProperty("valid");
  });

  it("keeps the decision a current answer gives and emits no legacy flag", () => {
    const result = normalizeJudgeResult({
      ...journaled,
      decision: "inconclusive",
      unavailableReason: "control-absent",
    });

    expect(result).toMatchObject({
      decision: "inconclusive",
      unavailableReason: "control-absent",
    });
    expect(result).not.toHaveProperty("valid");
  });
});
