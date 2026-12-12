import { describe, expect, it } from "vitest";
import {
  ALL_TOOL_NAMES,
  CLI_OPERATOR_TOOL_NAMES,
  SKILL_TOOL_NAMES,
} from "./index";

describe("CLI_OPERATOR_TOOL_NAMES", () => {
  it("has no duplicates", () => {
    expect(new Set(CLI_OPERATOR_TOOL_NAMES).size).toBe(
      CLI_OPERATOR_TOOL_NAMES.length,
    );
  });

  it("names only registered tools", () => {
    const known = new Set<string>([...ALL_TOOL_NAMES, ...SKILL_TOOL_NAMES]);
    expect(CLI_OPERATOR_TOOL_NAMES.filter((n) => !known.has(n))).toEqual([]);
  });
});
