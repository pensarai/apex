import { describe, expect, it } from "vitest";
import { DocumentEndpointSchema, ENDPOINT_TYPES } from "./schemas";

describe("endpoint types", () => {
  it("accepts and describes every type in ENDPOINT_TYPES", () => {
    const field = DocumentEndpointSchema.shape.endpointType;
    for (const [type, use] of Object.entries(ENDPOINT_TYPES)) {
      expect(field.safeParse(type).success).toBe(true);
      expect(field.description).toContain(`'${type}': ${use}`);
    }
    expect(field.safeParse("database").success).toBe(false);
  });
});
