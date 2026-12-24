import { expect, it, vi } from "vitest";
import { createUpdateGoalTool } from "./tool";

const input = {
  status: "blocked" as const,
  summary: "Missing access",
  evidence: [],
};
const call = { toolCallId: "claim", messages: [] };

it("preserves the unbound tool's existing receipt and the bound tool's schema", async () => {
  const legacy = createUpdateGoalTool();
  const bound = createUpdateGoalTool({
    sessionId: "ses_1",
    load: async () => null,
  });
  if (!legacy.execute) throw new Error("Missing goal executor");
  await expect(legacy.execute(input, call)).resolves.toEqual({
    recorded: true,
    note: "Recorded. End your turn now; the harness checks the claim.",
  });
  expect(bound.inputSchema).toBe(legacy.inputSchema);
  expect(bound.description).toBe(legacy.description);
});

it("propagates a failed host read without recording a claim", async () => {
  const failure = new Error("Goal storage unavailable");
  const load = vi.fn(async () => {
    throw failure;
  });
  const tool = createUpdateGoalTool({ sessionId: "ses_1", load });
  if (!tool.execute) throw new Error("Missing goal executor");
  await expect(tool.execute(input, call)).rejects.toBe(failure);
  expect(load).toHaveBeenCalledOnce();
});
