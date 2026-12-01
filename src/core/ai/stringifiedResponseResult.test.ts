import { describe, expect, it } from "vitest";
import { z } from "zod";
import { unwrapStringifiedResponseResult } from "./stringifiedResponseResult";

const schema = z.object({
  result: z.object({ summary: z.string(), findings: z.array(z.string()) }),
});
const result = { summary: "re-verified secure", findings: ["f1"] };

describe("unwrapStringifiedResponseResult", () => {
  it("decodes a result sent as a JSON string when it matches the schema", async () => {
    const input = JSON.stringify({ result: JSON.stringify(result) });
    const repaired = await unwrapStringifiedResponseResult(input, schema);
    expect(repaired && JSON.parse(repaired)).toEqual({ result });
  });

  it.each([
    ["an object result", JSON.stringify({ result })],
    ["a string that is not JSON", JSON.stringify({ result: "done" })],
    [
      "decoded JSON that fails the schema",
      JSON.stringify({ result: JSON.stringify({ summary: 1 }) }),
    ],
    ["a JSON scalar", JSON.stringify({ result: "42" })],
    ["input that is not JSON", "{result:"],
  ])("leaves %s to the model repair", async (_label, input) => {
    expect(
      await unwrapStringifiedResponseResult(input, schema),
    ).toBeUndefined();
  });
});
