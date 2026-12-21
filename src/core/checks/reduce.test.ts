import { describe, expect, it } from "vitest";
import fixture from "./fixtures/v1.json";
import {
  CheckEventSchema,
  CheckSchema,
  deriveCheckId,
  readCheck,
  reduceCheck,
  summarizeCheckCoverage,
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

  it("uses evidence from a completed attempt that agrees with an unfinished decision", () => {
    const evidence = event("observeVerified");
    const decision = event("verify");
    const checkEvents = [
      event("start"),
      evidence,
      decision,
      event("retry"),
      CheckEventSchema.parse({
        ...evidence,
        eventId: "retry-evidence",
        attemptId: events.retry.attemptId,
      }),
      CheckEventSchema.parse({
        ...decision,
        eventId: "retry-decision",
        attemptId: events.retry.attemptId,
        evidenceIds: ["retry-evidence"],
      }),
      CheckEventSchema.parse({
        ...event("finish"),
        eventId: "retry-finish",
        attemptId: events.retry.attemptId,
      }),
    ];
    expect(
      summarizeCheckCoverage({
        requested: [{ check: CheckSchema.parse(check) }],
        events: checkEvents,
        includeEvidenceIds: true,
      }),
    ).toMatchObject({
      status: "fully-tested",
      checks: [{ settled: true, evidenceIds: ["retry-evidence"] }],
    });
  });
});
