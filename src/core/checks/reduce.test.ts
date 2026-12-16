import { describe, expect, it } from "vitest";
import fixture from "./fixtures/v1.json";
import {
  CheckEventSchema,
  deriveCheckId,
  readCheck,
  reduceCheck,
} from "./index";

const { check, events, keys, legacy, scenarios } = fixture;

function event(name: string) {
  return CheckEventSchema.parse(events[name as keyof typeof events]);
}

describe("check lifecycle v1", () => {
  it.each(keys)("$name", ({ change, expected }) => {
    expect(deriveCheckId({ ...check.assignment, ...change })).toBe(expected);
  });

  it.each(scenarios)("$name", ({ change, order, replay, expect: expected }) => {
    const assignment = { ...check.assignment, ...change };
    const current = change
      ? { ...check, assignment, checkId: deriveCheckId(assignment) }
      : check;
    const result = reduceCheck(current, order.map(event));
    expect(result).toMatchObject({ state: "known", ...expected });
    if (replay) {
      expect(reduceCheck(current, [...order, ...replay].map(event))).toEqual(
        result,
      );
    }
  });

  it("reads an incomplete legacy record without inferring a verdict", () => {
    expect(readCheck(legacy)).toEqual({ state: "unknown" });
    expect(reduceCheck(legacy, [event("verify")])).toEqual({
      state: "unknown",
      complete: false,
    });
  });
});
