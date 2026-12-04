import { expect, it } from "vitest";
import { buildOpenRouterReasoning } from "./sync-reasoning-capabilities";

it("refreshes active and compatibility routes while retaining absent routes' settings", () => {
  const previous = {
    supported_efforts: ["low", "high"],
    default_effort: "low",
  };
  const current = { ...previous, default_effort: "high" };
  const result = buildOpenRouterReasoning(
    {
      data: [
        { id: "vendor/active", reasoning: current },
        { id: "vendor/compatibility", reasoning: current },
      ],
    },
    [
      { id: "vendor/active" },
      { id: "vendor/compatibility" },
      { id: "vendor/absent" },
    ],
    { "vendor/compatibility": previous, "vendor/absent": previous },
  );
  expect(result).toEqual({
    "vendor/active": current,
    "vendor/compatibility": current,
    "vendor/absent": previous,
  });
});
