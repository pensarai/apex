import { describe, expect, it } from "vitest";
import { z } from "zod";
import {
  type BusinessProcessInput,
  boundedAttributesSchema,
  businessProcessSchema,
  INVENTORY_INPUT_LIMITS,
  inventoryInputReasons,
  RESERVED_ATTRIBUTE_KEYS,
  RESERVED_PROCESS_ATTRIBUTE_KEYS,
  type ReviewedLinkInput,
  reviewedLinkSchema,
  serviceOperationFields,
  serviceOperationSchema,
} from "./serviceInventory";

// Fulfilment spans the storefront, the payments service and a warehouse
// system known only as a component.
const fulfilOrder: BusinessProcessInput = {
  name: "Fulfil an order",
  actors: ["customer", "warehouse clerk"],
  intendedOutcome: "A paid order is packed and shipped to its buyer.",
  attributes: { channel: "web", sla: { hours: 48 } },
  evidence: [{ source: "source", ref: "Order lifecycle runbook §2" }],
  steps: [
    {
      stepId: "checkout",
      name: "Submit the cart",
      componentRecordId: "cmp_storefront",
      operationId: "op_checkout",
      flowRecordId: "flow_store_to_payments",
    },
    {
      stepId: "charge",
      name: "Charge the card",
      componentRecordId: "cmp_payments",
      operationId: "op_charge",
    },
    {
      stepId: "pick",
      name: "Pick and pack",
      componentRecordId: "cmp_warehouse",
    },
  ],
};

const refundOrder: BusinessProcessInput = {
  name: "Refund an order",
  evidence: [{ source: "asserted", ref: "Support handbook" }],
  steps: [
    {
      stepId: "refund",
      name: "Refund the charge",
      componentRecordId: "cmp_payments",
      operationId: "op_charge",
    },
  ],
};

const processIssues = (input: unknown) =>
  businessProcessSchema.safeParse(input).error?.issues ?? [];

describe("business process contract", () => {
  it("round-trips a cross-service process with a component-only step", () => {
    const parsed = businessProcessSchema.parse(fulfilOrder);
    expect(
      businessProcessSchema.parse(JSON.parse(JSON.stringify(parsed))),
    ).toEqual(parsed);
    expect(parsed).toMatchObject(fulfilOrder);
    expect(new Set(parsed.steps.map((s) => s.componentRecordId)).size).toBe(3);
    expect(parsed.steps.map((s) => s.stepId)).toEqual([
      "checkout",
      "charge",
      "pick",
    ]);
    expect(parsed.steps[2]).not.toHaveProperty("operationId");
  });

  it("lets two processes reference the same operation", () => {
    const [a, b] = [fulfilOrder, refundOrder].map((p) =>
      businessProcessSchema.parse(p),
    );
    expect(a?.steps.map((s) => s.operationId)).toContain("op_charge");
    expect(b?.steps.map((s) => s.operationId)).toContain("op_charge");
  });

  it("records facts the source does not support as unknown", () => {
    expect(businessProcessSchema.parse(refundOrder)).toMatchObject({
      actors: null,
      intendedOutcome: null,
      state: "active",
      attributes: {},
    });
  });

  it.each(
    RESERVED_PROCESS_ATTRIBUTE_KEYS,
  )("rejects an attribute that overrides the process field '%s'", (key) => {
    expect(
      processIssues({ ...refundOrder, attributes: { [key.toUpperCase()]: 1 } }),
    ).toContainEqual(
      expect.objectContaining({ path: ["attributes", key.toUpperCase()] }),
    );
  });

  it("reserves every process field name", () => {
    expect(RESERVED_PROCESS_ATTRIBUTE_KEYS).toEqual(
      expect.arrayContaining(Object.keys(businessProcessSchema.shape)),
    );
  });

  it("allows an operation field name that is not a process field", () => {
    expect(
      businessProcessSchema.safeParse({
        ...refundOrder,
        attributes: { kind: "batch", intendedBehavior: "n/a" },
      }).success,
    ).toBe(true);
  });

  it("rejects process attributes over the size and depth limits", () => {
    const big = "x".repeat(INVENTORY_INPUT_LIMITS.attributesBytes);
    expect(
      processIssues({ ...refundOrder, attributes: { big } }),
    ).toContainEqual(expect.objectContaining({ path: ["attributes"] }));
    const nest = (levels: number): unknown =>
      levels === 1 ? { leaf: 1 } : { inner: nest(levels - 1) };
    const depth = INVENTORY_INPUT_LIMITS.attributesDepth;
    expect(
      businessProcessSchema.safeParse({
        ...refundOrder,
        attributes: nest(depth),
      }).success,
    ).toBe(true);
    expect(
      processIssues({ ...refundOrder, attributes: nest(depth + 1) }).map(
        (i) => i.message,
      ),
    ).toContain(`Nested deeper than ${depth} levels.`);
    const polluted = JSON.parse('{"a":{"__proto__":{"polluted":true}}}');
    expect(
      processIssues({ ...refundOrder, attributes: polluted }),
    ).not.toHaveLength(0);
  });

  it.each([
    ["no steps", { steps: [] }],
    [
      "too many steps",
      {
        steps: Array.from(
          { length: INVENTORY_INPUT_LIMITS.processSteps + 1 },
          (_, i) => ({ stepId: `s${i}`, name: "s", componentRecordId: "c" }),
        ),
      },
    ],
    [
      "a repeated step id",
      {
        steps: [
          { stepId: "a", name: "one", componentRecordId: "c" },
          { stepId: "a", name: "two", componentRecordId: "c" },
        ],
      },
    ],
    ["a step without a component", { steps: [{ stepId: "a", name: "a" }] }],
    [
      "a branching step",
      {
        steps: [
          {
            stepId: "a",
            name: "a",
            componentRecordId: "c",
            next: ["b", "c"],
          },
        ],
      },
    ],
    ["no evidence", { evidence: [] }],
    ["an unknown state", { state: "draft" }],
    ["an empty name", { name: " " }],
  ])("rejects %s", (_, override) => {
    expect(processIssues({ ...refundOrder, ...override })).not.toHaveLength(0);
  });

  it("rejects steps over the byte limit", () => {
    const steps = Array.from(
      { length: INVENTORY_INPUT_LIMITS.processSteps },
      (_, i) => ({
        stepId: `s${i}`,
        name: "n".repeat(INVENTORY_INPUT_LIMITS.nameChars),
        componentRecordId: "c",
      }),
    );
    expect(processIssues({ ...refundOrder, steps })).toContainEqual(
      expect.objectContaining({ path: ["steps"] }),
    );
  });
});

const confirmedControl: ReviewedLinkInput = {
  source: { kind: "operation", operationId: "op_charge", version: 3 },
  target: { kind: "control", recordId: "ctl_idempotency_key" },
  scope: "confirmed",
  evidence: [{ source: "observed", ref: "Replayed POST /charges" }],
};

const linkIssues = (input: unknown) =>
  reviewedLinkSchema.safeParse(input).error?.issues ?? [];

describe("reviewed link contract", () => {
  it.each<[string, ReviewedLinkInput]>([
    ["an operation-confirmed control", confirmedControl],
    [
      "a component-wide control a process inherits",
      {
        ...confirmedControl,
        source: { kind: "process", processId: "proc_fulfil", version: 1 },
        scope: "inherited",
      },
    ],
    [
      "a threat",
      {
        ...confirmedControl,
        target: { kind: "threat", recordId: "thr_double_charge" },
      },
    ],
    [
      "a pentest objective",
      {
        ...confirmedControl,
        target: {
          kind: "objective",
          pentestId: "pt_1",
          targetId: "tgt_payments",
          objectiveIndex: 0,
        },
      },
    ],
  ])("accepts %s", (_, input) => {
    expect(reviewedLinkSchema.parse(input)).toEqual(input);
  });

  it.each([
    ["a missing scope", { scope: undefined }],
    ["an unknown scope", { scope: "assumed" }],
    [
      "an unknown target kind",
      { target: { kind: "finding", recordId: "f_1" } },
    ],
    [
      "an objective without its target",
      { target: { kind: "objective", pentestId: "pt_1", objectiveIndex: 0 } },
    ],
    [
      "a negative objective index",
      {
        target: {
          kind: "objective",
          pentestId: "pt_1",
          targetId: "t",
          objectiveIndex: -1,
        },
      },
    ],
    [
      "a source without a version",
      { source: { kind: "operation", operationId: "op_charge" } },
    ],
    [
      "a version zero",
      { source: { kind: "process", processId: "p", version: 0 } },
    ],
    [
      "an operation source carrying a process id",
      {
        source: {
          kind: "operation",
          operationId: "op",
          processId: "p",
          version: 1,
        },
      },
    ],
    ["no evidence", { evidence: [] }],
    ["a completion flag", { completed: true }],
  ])("rejects %s", (_, override) => {
    expect(linkIssues({ ...confirmedControl, ...override })).not.toHaveLength(
      0,
    );
  });
});

describe("bounded attributes factory", () => {
  it("rejects only the reserved keys it was given", () => {
    const schema = boundedAttributesSchema(["owner"]);
    expect(schema.safeParse({ OWNER: "x" }).success).toBe(false);
    expect(schema.safeParse({ name: "x" }).success).toBe(true);
  });

  it("keeps the operation's reserved keys equal to its fields and stored fields", () => {
    expect(RESERVED_ATTRIBUTE_KEYS).toEqual(
      expect.arrayContaining(Object.keys(serviceOperationFields)),
    );
  });
});

describe("JSON Schema", () => {
  it.each([
    ["business process", businessProcessSchema],
    ["reviewed link", reviewedLinkSchema],
  ])("describes the %s for tool and API producers", (_, schema) => {
    for (const io of ["input", "output"] as const) {
      expect(z.toJSONSchema(schema, { io })).toHaveProperty("properties");
    }
  });
});

describe("rejection reasons", () => {
  const SECRET = "zq-private-7731";

  it.each<[string, z.ZodType, unknown]>([
    [
      "an unknown field",
      businessProcessSchema,
      { ...refundOrder, [SECRET]: SECRET },
    ],
    [
      "an unknown step field",
      businessProcessSchema,
      {
        ...refundOrder,
        steps: [
          { stepId: "a", name: "a", componentRecordId: "c", [SECRET]: 1 },
        ],
      },
    ],
    [
      "a reserved attribute key in another case",
      businessProcessSchema,
      { ...refundOrder, attributes: { NAME: SECRET } },
    ],
    [
      "a prototype key under a private key",
      businessProcessSchema,
      {
        ...refundOrder,
        attributes: JSON.parse(`{"${SECRET}":{"__proto__":{}}}`),
      },
    ],
    [
      "an over-long attribute key",
      businessProcessSchema,
      {
        ...refundOrder,
        attributes: { [SECRET.repeat(20)]: 1 },
      },
    ],
    [
      "an over-deep private key",
      businessProcessSchema,
      { ...refundOrder, attributes: { [SECRET]: [[[[[SECRET]]]]] } },
    ],
    [
      "a non-JSON attribute value",
      businessProcessSchema,
      { ...refundOrder, attributes: { [SECRET]: Number.NaN } },
    ],
    [
      "a wrong-typed name",
      businessProcessSchema,
      { ...refundOrder, name: [SECRET] },
    ],
    [
      "an unknown state",
      businessProcessSchema,
      { ...refundOrder, state: SECRET },
    ],
    [
      "a credential-bearing reference",
      businessProcessSchema,
      {
        ...refundOrder,
        evidence: [
          { source: "source", ref: `https://${SECRET}:x@docs.example` },
        ],
      },
    ],
    [
      "a repeated step id",
      businessProcessSchema,
      {
        ...refundOrder,
        steps: [
          { stepId: SECRET, name: "a", componentRecordId: "c" },
          { stepId: SECRET, name: "b", componentRecordId: "c" },
        ],
      },
    ],
    [
      "an unknown link target kind",
      reviewedLinkSchema,
      { ...confirmedControl, target: { kind: SECRET, recordId: SECRET } },
    ],
    [
      "an unknown link scope",
      reviewedLinkSchema,
      { ...confirmedControl, scope: SECRET },
    ],
    [
      "an unknown operation field",
      serviceOperationSchema,
      {
        componentRecordId: "c",
        name: "n",
        evidence: [{ source: "source", ref: "r" }],
        [SECRET]: SECRET,
      },
    ],
  ])("never quote the input for %s", (_, schema, input) => {
    const error = schema.safeParse(input).error;
    expect(error).toBeDefined();
    const reasons = inventoryInputReasons(error as z.ZodError);
    expect(reasons.length).toBeGreaterThan(0);
    expect(reasons.join("\n")).not.toContain("zq-private");
    const custom = error?.issues.filter((i) => i.code === "custom") ?? [];
    expect(custom.map((i) => i.message).join("\n")).not.toContain("zq-private");
  });

  it("names the schema field and the reserved key it shadows", () => {
    const error = businessProcessSchema.safeParse({
      ...refundOrder,
      attributes: { Steps: 1 },
    }).error as z.ZodError;
    expect(inventoryInputReasons(error)).toEqual([
      "attributes: Shadows the common field 'steps'; set it there, not in attributes.",
    ]);
  });

  it("keeps array positions and known field names in paths", () => {
    const error = businessProcessSchema.safeParse({
      ...refundOrder,
      steps: [{ stepId: "a", name: "a", componentRecordId: "" }],
    }).error as z.ZodError;
    expect(inventoryInputReasons(error)).toEqual([
      "steps[0].componentRecordId is below its minimum of 1",
    ]);
  });
});
