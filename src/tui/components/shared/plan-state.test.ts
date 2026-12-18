import type { ModelMessage } from "ai";
import { describe, expect, it } from "vitest";
import { prepareToolResults } from "../../../core/ai/contextManagement";
import type { PlanSnapshot } from "../../../core/harness/plan";
import { convertModelMessagesToUI } from "../../../core/session/persistence";
import type { DisplayMessage } from "../agent-display";
import { latestPlanSnapshot, recordedPlanSnapshot } from "./plan-state";

const plan: PlanSnapshot = {
  version: 1,
  revision: 3,
  plan: [{ step: "Verify the patch", status: "in_progress" }],
};
const message = (
  result: unknown,
  status: DisplayMessage["status"] = "completed",
): DisplayMessage => ({
  role: "tool",
  toolName: "update_plan",
  toolCallId: "call",
  createdAt: new Date(0),
  content: "",
  result,
  status,
});

describe("TUI accepted plan", () => {
  it("rebuilds a fresh display from recorded tool events after compacted messages are empty", () => {
    const seed = recordedPlanSnapshot(
      [
        {
          event: "tool-result",
          payload: {
            toolCallId: "call",
            toolName: "update_plan",
            result: plan,
            sessionId: "root",
          },
        },
        {
          event: "tool-result",
          payload: {
            toolCallId: "child-call",
            toolName: "update_plan",
            result: { ...plan, revision: 4 },
            sessionId: "child",
          },
        },
      ],
      "root",
    );
    expect(latestPlanSnapshot([], seed)).toEqual(
      latestPlanSnapshot([message(plan)]),
    );
  });
  it("uses the recorded seed when a converted history contains a cleared result", () => {
    const history: ModelMessage[] = [
      {
        role: "assistant",
        content: [
          {
            type: "tool-call",
            toolCallId: "call",
            toolName: "update_plan",
            input: {},
          },
        ],
      },
      {
        role: "tool",
        content: [
          {
            type: "tool-result",
            toolCallId: "call",
            toolName: "update_plan",
            output: { type: "json", value: plan },
          },
        ],
      },
    ];
    const fitted = prepareToolResults(history, {
      maxBytes: 100,
      cleared: new Set(["call"]),
    });
    const messages = convertModelMessagesToUI(fitted);
    expect(
      messages.find((message) => message.role === "tool")?.result,
    ).toContain("result cleared");
    expect(latestPlanSnapshot(messages, plan)).toEqual(plan);
    expect(() =>
      latestPlanSnapshot([...messages, message({ broken: true })], plan),
    ).toThrow();
  });
  it("retains its recorded seed when compaction removes the display result", () => {
    expect(latestPlanSnapshot([], plan)).toEqual(plan);
    expect(latestPlanSnapshot([message(plan)])).toEqual(plan);
  });
  it("keeps failed writes from advancing the plan", () => {
    expect(
      latestPlanSnapshot(
        [
          message({ success: false }),
          message({ blocked: true, reason: "denied" }),
          message({ ...plan, revision: 4 }, "error"),
        ],
        plan,
      ),
    ).toEqual(plan);
  });
  it("does not regress on late delivery and applies clear", () => {
    expect(
      latestPlanSnapshot([message(plan), message({ ...plan, revision: 1 })]),
    ).toEqual(plan);
    expect(
      latestPlanSnapshot([message({ version: 1, revision: 4, plan: [] })], plan)
        ?.plan,
    ).toEqual([]);
  });
  it("fails visibly for malformed accepted output", () => {
    expect(() =>
      latestPlanSnapshot([
        message({
          version: 1,
          revision: 4,
          plan: [{ step: "x", status: "cancelled" }],
        }),
      ]),
    ).toThrow();
  });
});
