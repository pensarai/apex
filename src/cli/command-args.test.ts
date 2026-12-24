import { describe, expect, it } from "vitest";
import { parseCommandArgs, UsageError } from "./command-args";

const spec = {
  options: { id: { type: "string" }, json: { type: "boolean" } },
  maxPositionals: 1,
  usage: "cmd <x> [--id <id>] [--json]",
} as const;

describe("parseCommandArgs", () => {
  it("returns values and positionals for an unambiguous command line", () => {
    expect(parseCommandArgs(["a", "--id=7", "--json"], spec)).toEqual({
      values: { id: "7", json: true },
      positionals: ["a"],
    });
    expect(parseCommandArgs(["--id", "-", "a"], spec).values.id).toBe("-");
    expect(parseCommandArgs(["--id", "- item"], spec).values.id).toBe("- item");
    expect(parseCommandArgs(["--id", "-1"], spec).values.id).toBe("-1");
    expect(parseCommandArgs(["--id", "--- a"], spec).values.id).toBe("--- a");
  });

  it.each([
    [["a", "b"], 'unexpected argument "b"'],
    [["a", "--id", "1", "--id=2"], "--id is given more than once"],
    [["a", "--json", "--json"], "--json is given more than once"],
    [["a", "--id="], "--id needs a value"],
    [["a", "--id"], "--id needs a value"],
    [["a", "--id", "--json"], "--id needs a value"],
    [["a", "--id", "--other=1"], "--id needs a value"],
    [["--id", "--", "a"], "--id needs a value"],
    [["--id", "--other=line one\nline two"], "--id needs a value"],
    [["a", "--id", "-j"], "--id needs a value"],
    [["a", "--json=1"], "--json takes no value"],
    [["a", "--other"], "unknown option --other"],
  ])("refuses %j", (args, message) => {
    const run = () => parseCommandArgs(args, spec);
    expect(run).toThrow(UsageError);
    expect(run).toThrow(message);
  });
});
