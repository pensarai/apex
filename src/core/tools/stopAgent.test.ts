import { describe, expect, it, vi } from "vitest";
import type { SubagentSpawner } from "../harness/subagentSpawner";
import { stopAgent } from "./stopAgent";
import type { ToolContext } from "./types";

function run(ctx: Partial<ToolContext>, sessionId = "ses_child") {
  const execute = stopAgent({
    session: { id: "ses_root", rootPath: "/unused", targets: [] },
    ...ctx,
  } as ToolContext).execute;
  if (!execute) throw new Error("stop_agent has no executor");
  return execute(
    { sessionId, toolCallDescription: "Stop a worker" },
    { toolCallId: "call-1", messages: [] },
  );
}

describe("stop_agent", () => {
  it("stops one child of the calling agent", async () => {
    const cancelLive = vi.fn<NonNullable<SubagentSpawner["cancelLive"]>>(() => [
      { childId: "ses_child", parentId: "ses_lead", startedAt: "t" },
    ]);
    const subagentSpawner = { cancelLive } as unknown as SubagentSpawner;
    await expect(
      run({ subagentSpawner, subagentId: "ses_lead" }),
    ).resolves.toEqual({ success: true, sessionId: "ses_child" });
    expect(cancelLive).toHaveBeenCalledWith("ses_lead", "ses_child");
  });

  it("reports a session that is not its running child as not found", async () => {
    const subagentSpawner = {
      cancelLive: () => [],
    } as unknown as SubagentSpawner;
    await expect(run({ subagentSpawner })).resolves.toMatchObject({
      success: false,
      error: "not_found",
    });
  });

  it("reports unavailable when the host cannot stop a child", async () => {
    await expect(
      run({ subagentSpawner: {} as SubagentSpawner }),
    ).resolves.toMatchObject({ success: false, error: "unavailable" });
    await expect(run({})).resolves.toMatchObject({
      success: false,
      error: "unavailable",
    });
  });
});
