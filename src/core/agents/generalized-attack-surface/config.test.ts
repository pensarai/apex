import { describe, expect, it } from "vitest";
import { generalizedAttackSurfaceConfig } from "./config";

describe("generalized-attack-surface config", () => {
  it("ends the run through the report tool, which the harness holds while background workers run", async () => {
    expect(generalizedAttackSurfaceConfig.runEndingTools).toEqual([
      "create_attack_surface_report",
    ]);
    const stops = [
      generalizedAttackSurfaceConfig.hooks?.stopWhen?.(
        {} as never,
        {} as never,
      ),
    ].flat();
    const step = (toolName: string) => ({ toolCalls: [{ toolName }] });
    const stopped = async (steps: unknown[]) =>
      (await Promise.all(stops.map((stop) => stop?.({ steps } as never)))).some(
        Boolean,
      );
    expect(await stopped([step("create_attack_surface_report")])).toBe(false);
    expect(await stopped(Array(10_000).fill(step("execute_command")))).toBe(
      true,
    );
  });
});
