import { describe, expect, it } from "vitest";
import {
  continuationMessage,
  goalBriefMessage,
  goalEndedMessage,
  isGoalControlMessage,
} from "./prompt";
import { createGoal, endGoal } from "./types";

const goal = createGoal({
  sessionId: "ses_1",
  objective: "make the tests pass",
  maxRounds: 5,
});

describe("goal messages", () => {
  it("brief the objective and rules without a round, so the message never changes", () => {
    const brief = goalBriefMessage(goal);
    expect(brief).toContain("<objective>\nmake the tests pass\n</objective>");
    expect(brief).toContain("at most 5 rounds");
    expect(brief).not.toMatch(/Round \d/);
    expect(goalBriefMessage({ ...goal, rounds: 3 })).toBe(brief);
  });

  it("carry the round on each continuation, which a UI still hides", () => {
    const message = continuationMessage(["no evidence"], {
      ...goal,
      rounds: 2,
    });
    expect(message).toContain("Round 3 of at most 5.");
    expect(message).toContain("- no evidence");
    expect(isGoalControlMessage(message)).toBe(true);
  });

  it("say when a goal is no longer active, and refuse one that is", () => {
    expect(
      goalEndedMessage(endGoal(goal, "cancelled", "ended_by_operator", null)),
    ).toBe(
      'The goal "make the tests pass" was ended and is no longer active. Do not keep working toward it unless the operator asks.',
    );
    expect(() => goalEndedMessage(goal)).toThrow(/still active/);
  });
});
