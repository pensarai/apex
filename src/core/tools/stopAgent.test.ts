import { describe, expect, it, vi } from "vitest";
import type { SubagentSpawner } from "../harness/subagentSpawner";
import { ALL_TOOL_NAMES, PLAN_MODE_TOOL_NAMES } from "./index";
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
    { toolCallId: "call-1", context: {}, messages: [] },
  );
}

describe("stop_agent", () => {
  it("is offered to the operator, which can start background recon workers, outside plan mode only", () => {
    expect(ALL_TOOL_NAMES).toContain("stop_agent");
    expect(PLAN_MODE_TOOL_NAMES).not.toContain("stop_agent");
  });

  it("waits for the host to stop one child of the calling agent and reports how it ended", async () => {
    const stop = vi.fn<NonNullable<SubagentSpawner["stop"]>>();
    const subagentSpawner = { stop } as unknown as SubagentSpawner;

    stop.mockResolvedValueOnce({ status: "stopped" });
    await expect(
      run({ subagentSpawner, subagentId: "ses_lead" }),
    ).resolves.toEqual({
      success: true,
      status: "stopped",
      sessionId: "ses_child",
    });
    expect(stop).toHaveBeenCalledWith("ses_lead", "ses_child", "parent");

    stop.mockResolvedValueOnce({ status: "already finished" });
    await expect(run({ subagentSpawner })).resolves.toEqual({
      success: true,
      status: "already finished",
      sessionId: "ses_child",
    });
    expect(stop).toHaveBeenLastCalledWith("ses_root", "ses_child", "parent");

    stop.mockResolvedValueOnce({ status: "not_found" });
    await expect(run({ subagentSpawner })).resolves.toMatchObject({
      success: false,
      error: "not_found",
    });
  });

  it("says an unconfirmed stop may still be finishing its commands", async () => {
    const subagentSpawner = {
      stop: async () => ({ status: "stopping" }),
      cancelLive: vi.fn(),
    } as unknown as SubagentSpawner;
    const result = await run({ subagentSpawner });
    expect(result).toMatchObject({
      success: true,
      status: "stopping",
      sessionId: "ses_child",
    });
    expect((result as { message: string }).message).toMatch(
      /did not confirm within 20 s.*completion will still be delivered.*may still be finishing/,
    );
    expect(subagentSpawner.cancelLive).not.toHaveBeenCalled();
  });

  it("falls back to aborting without waiting on a host that cannot stop and wait", async () => {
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
