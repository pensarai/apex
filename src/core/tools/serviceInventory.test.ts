import { describe, expect, it } from "vitest";
import { z } from "zod";
import {
  INVENTORY_INPUT_LIMITS,
  RESERVED_ATTRIBUTE_KEYS,
  type ServiceOperationInput,
  serviceOperationSchema,
  UNKNOWN_OPERATION_KIND,
} from "./serviceInventory";

const httpExport: ServiceOperationInput = {
  componentRecordId: "cmp_reports01",
  canonicalKey: "POST /exports",
  name: "Request a report export",
  kind: "http",
  intendedBehavior: "Queue an export of a finished report for its owner.",
  actors: ["report owner"],
  attributes: { method: "POST", path: "/exports" },
  evidence: [
    {
      source: "source",
      ref: "Reports API OpenAPI contract, POST /exports",
      revision: "v3.2.0",
      attribution: "Reports team",
    },
  ],
};

const binderPackage: ServiceOperationInput = {
  componentRecordId: "cmp_binder",
  name: "Package archive",
  kind: "folio-pack",
  intendedBehavior:
    "Collect a prepared report and its manifest in one archive.",
  actors: ["export worker"],
  attributes: { archiveFormat: "Folio", manifest: "Embedded" },
  evidence: [{ source: "source", ref: "Service handbook", revision: "r17" }],
};

// A kind no code knows, with nested attributes in the source's own terms.
const redactDocument: ServiceOperationInput = {
  componentRecordId: "cmp_docdesk",
  canonicalKey: "manifest:redact-v2",
  name: "Redact a contract",
  kind: "pdf-redaction",
  actors: [],
  attributes: {
    profile: { name: "legal", rules: ["ssn", "iban"], strict: true },
    pagesPerJob: 0,
    watermark: null,
  },
  evidence: [{ source: "asserted", ref: "Docdesk runbook §4" }],
};

const roundTrip = (input: unknown) => {
  const first = serviceOperationSchema.parse(input);
  const again = serviceOperationSchema.parse(JSON.parse(JSON.stringify(first)));
  return { first, again };
};

const issuesOf = (input: unknown) =>
  serviceOperationSchema.safeParse(input).error?.issues ?? [];

describe("service operation contract", () => {
  it.each([
    ["an HTTP operation", httpExport],
    ["the Binder folio-pack operation", binderPackage],
    ["an invented document operation", redactDocument],
  ])("round-trips %s through the same schema", (_, input) => {
    const { first, again } = roundTrip(input);
    expect(again).toEqual(first);
    expect(first).toMatchObject(input);
  });

  it("preserves unknown attribute keys, nesting, zero, false and null verbatim", () => {
    const { first } = roundTrip(redactDocument);
    expect(first.attributes).toStrictEqual(redactDocument.attributes);
  });

  it("records facts the source does not support as unknown", () => {
    const parsed = serviceOperationSchema.parse({
      componentRecordId: "cmp_binder",
      name: "Unpack archive",
      evidence: [{ source: "inferred", ref: "Service handbook" }],
    });
    expect(parsed).toMatchObject({
      kind: UNKNOWN_OPERATION_KIND,
      intendedBehavior: null,
      actors: null,
      state: "active",
      attributes: {},
    });
    expect(parsed.canonicalKey).toBeUndefined();
  });

  it("keeps an empty actor list distinct from unknown actors", () => {
    expect(serviceOperationSchema.parse(redactDocument).actors).toEqual([]);
  });

  it.each(
    RESERVED_ATTRIBUTE_KEYS,
  )("rejects an attribute that overrides the common field '%s'", (key) => {
    const issues = issuesOf({
      ...binderPackage,
      attributes: { [key.toUpperCase()]: "x" },
    });
    expect(issues).toContainEqual(
      expect.objectContaining({ path: ["attributes", key.toUpperCase()] }),
    );
  });

  it("allows a common field's name as a nested attribute key", () => {
    expect(
      serviceOperationSchema.safeParse({
        ...binderPackage,
        attributes: { manifest: { name: "folio.json", kind: "json" } },
      }).success,
    ).toBe(true);
  });

  it.each([
    "__proto__",
    "constructor",
    "prototype",
  ])("rejects the prototype key '%s' at any depth", (key) => {
    const attributes = JSON.parse(`{"nested":{"${key}":{"polluted":true}}}`);
    expect(issuesOf({ ...binderPackage, attributes })).toContainEqual(
      expect.objectContaining({ path: ["attributes", "nested", key] }),
    );
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });

  it("rejects attributes nested deeper than the limit, and accepts the limit", () => {
    const nest = (levels: number): unknown =>
      levels === 1 ? { leaf: 1 } : { inner: nest(levels - 1) };
    const depth = INVENTORY_INPUT_LIMITS.attributesDepth;
    expect(
      serviceOperationSchema.safeParse({
        ...binderPackage,
        attributes: nest(depth),
      }).success,
    ).toBe(true);
    expect(
      issuesOf({ ...binderPackage, attributes: nest(depth + 1) }).map(
        (i) => i.message,
      ),
    ).toContain(`Nested deeper than ${depth} levels.`);
    const arrays = { list: [[[[["too deep"]]]]] };
    expect(issuesOf({ ...binderPackage, attributes: arrays })).not.toHaveLength(
      0,
    );
  });

  it("stops at the depth limit on a cyclic value", () => {
    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;
    expect(issuesOf({ ...binderPackage, attributes: cyclic })).not.toHaveLength(
      0,
    );
  });

  it("rejects oversized attributes, evidence and actors", () => {
    const big = "x".repeat(INVENTORY_INPUT_LIMITS.attributesBytes);
    expect(issuesOf({ ...binderPackage, attributes: { big } })).toContainEqual(
      expect.objectContaining({ path: ["attributes"] }),
    );
    const evidence = Array.from({ length: 20 }, (_, i) => ({
      source: "source",
      ref: `${"r".repeat(480)}${i}`,
      revision: "v".repeat(200),
    }));
    expect(issuesOf({ ...binderPackage, evidence })).toContainEqual(
      expect.objectContaining({ path: ["evidence"] }),
    );
    const actors = Array.from({ length: 20 }, () => "a".repeat(200));
    expect(issuesOf({ ...binderPackage, actors })).toContainEqual(
      expect.objectContaining({ path: ["actors"] }),
    );
  });

  it("rejects values JSON and Postgres cannot store", () => {
    for (const value of [Number.NaN, Number.POSITIVE_INFINITY, undefined, 1n]) {
      expect(
        issuesOf({ ...binderPackage, attributes: { value } }),
      ).not.toHaveLength(0);
    }
    expect(
      issuesOf({ ...binderPackage, attributes: { note: "a\u0000b" } }),
    ).not.toHaveLength(0);
    expect(
      issuesOf({ ...binderPackage, attributes: ["not", "an object"] }),
    ).not.toHaveLength(0);
  });

  it.each([
    ["an empty component id", { componentRecordId: " " }],
    ["a multi-line component id", { componentRecordId: "cmp_a\ncmp_b" }],
    [
      "an overlong component id",
      {
        componentRecordId: "c".repeat(INVENTORY_INPUT_LIMITS.recordIdChars + 1),
      },
    ],
    ["an empty canonical key", { canonicalKey: "" }],
    ["no evidence", { evidence: [] }],
    [
      "an unknown evidence source",
      { evidence: [{ source: "rumor", ref: "x" }] },
    ],
    [
      "an evidence item without a reference",
      { evidence: [{ source: "source" }] },
    ],
    [
      "a reference carrying credentials",
      {
        evidence: [
          { source: "source", ref: "https://bob:hunter2@docs.example/api" },
        ],
      },
    ],
    [
      "a multi-line reference",
      { evidence: [{ source: "source", ref: "a\nb" }] },
    ],
    ["an unknown lifecycle state", { state: "deleted" }],
    ["an empty kind", { kind: "" }],
  ])("rejects %s", (_, override) => {
    expect(issuesOf({ ...binderPackage, ...override })).not.toHaveLength(0);
  });

  it("rejects an unknown common field instead of dropping it", () => {
    expect(issuesOf({ ...binderPackage, method: "POST" })).toContainEqual(
      expect.objectContaining({ code: "unrecognized_keys", keys: ["method"] }),
    );
  });

  it("describes itself as JSON Schema for tool and API producers", () => {
    for (const io of ["input", "output"] as const) {
      const schema = z.toJSONSchema(serviceOperationSchema, { io }) as {
        properties: Record<string, unknown>;
      };
      expect(Object.keys(schema.properties)).toContain("attributes");
    }
  });
});
