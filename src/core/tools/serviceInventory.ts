import { z } from "zod";
import { EVIDENCE_SOURCES } from "./topologyRecordSchemas";

/**
 * The service inventory input contract: one shape every producer (recon, chat,
 * REST, MCP, an editor) uses to describe an operation of a documented
 * component, whatever kind of service it is. Kinds, subtypes and attributes
 * are descriptive data only: nothing may derive access, scope or completion
 * from them. Identity, references and attribution are the store's to check.
 */

/** Lifecycle of an operation version; a retired version keeps the operation's history. */
export const OPERATION_STATES = ["active", "retired"] as const;
export type OperationState = (typeof OPERATION_STATES)[number];

/** The kind recorded when the source does not support a specific one. */
export const UNKNOWN_OPERATION_KIND = "unknown";

/**
 * Text limits match Console's storage ceilings. JSON payloads are measured as
 * UTF-8 `JSON.stringify` bytes at half the store's ceiling, which measures
 * Postgres's wider `jsonb::text`.
 */
export const INVENTORY_INPUT_LIMITS = {
  recordIdChars: 200,
  canonicalKeyChars: 1000,
  nameChars: 500,
  kindChars: 200,
  intendedBehaviorChars: 8000,
  intendedOutcomeChars: 8000,
  actorChars: 200,
  refChars: 500,
  revisionChars: 200,
  attributionChars: 500,
  evidenceItems: 20,
  attributeKeyChars: 200,
  /** Nested objects and arrays, counting the attributes object itself. */
  attributesDepth: 5,
  attributesBytes: 8192,
  evidenceBytes: 8192,
  actorsBytes: 2048,
  processSteps: 50,
  stepsBytes: 16384,
} as const;

const L = INVENTORY_INPUT_LIMITS;

// Postgres text and jsonb cannot hold NUL; a one-line field holds no control characters.
const NUL = "\u0000";
const CONTROL = /\p{Cc}/u;

const line = (max: number) =>
  z
    .string()
    .trim()
    .min(1)
    .max(max)
    .refine(
      (s) => !CONTROL.test(s),
      "Must be one line without control characters.",
    );

const text = (max: number) =>
  z
    .string()
    .trim()
    .min(1)
    .max(max)
    .refine((s) => !s.includes(NUL), "Must not contain NUL characters.");

const jsonBytes = (value: unknown) => Buffer.byteLength(JSON.stringify(value));

const withinBytes =
  (max: number, what: string) => (value: unknown, ctx: z.RefinementCtx) => {
    const size = jsonBytes(value);
    if (size > max)
      ctx.addIssue({
        code: "custom",
        message: `${what} is ${size} bytes as JSON; the limit is ${max}.`,
      });
  };

/** Keys that would replace an object's prototype wherever they appear. */
const PROTOTYPE_KEYS = new Set(["__proto__", "constructor", "prototype"]);

/** Fields of a stored operation version that sit beside the input's own. */
const STORED_FIELDS = [
  "id",
  "operationId",
  "workspaceId",
  "version",
  "currentVersion",
  "actor",
  "contentHash",
  "recordedAt",
  "createdAt",
  "updatedAt",
] as const;

/**
 * Bounded, extensible attributes: unknown keys and values are kept verbatim.
 * Rejects `reservedKeys` at the top level in any letter case, prototype keys at
 * any depth, and anything over the depth, size and key limits. Messages name
 * only reserved names and limits, never the caller's keys or values.
 */
export function boundedAttributesSchema(reservedKeys: readonly string[]) {
  const reserved = new Map(reservedKeys.map((k) => [k.toLowerCase(), k]));

  // Checks the raw value, before Zod drops prototype keys it will not copy.
  const check = (value: unknown, ctx: z.RefinementCtx) => {
    const issue = (path: PropertyKey[], message: string) =>
      ctx.addIssue({ code: "custom", message, path });
    const walk = (node: unknown, path: PropertyKey[], depth: number) => {
      if (typeof node === "string") {
        if (node.includes(NUL)) issue(path, "Must not contain NUL characters.");
        return;
      }
      if (typeof node !== "object" || node === null) return;
      if (depth > L.attributesDepth) {
        issue(path, `Nested deeper than ${L.attributesDepth} levels.`);
        return;
      }
      const entries = Array.isArray(node)
        ? node.map((v, i) => [i, v] as const)
        : Object.keys(node).map(
            (k) => [k, (node as Record<string, unknown>)[k]] as const,
          );
      for (const [key, child] of entries) {
        const at = [...path, key];
        if (typeof key === "string") {
          const common = depth === 1 && reserved.get(key.toLowerCase());
          if (PROTOTYPE_KEYS.has(key))
            issue(at, "Uses a reserved prototype key.");
          else if (common)
            issue(
              at,
              `Shadows the common field '${common}'; set it there, not in attributes.`,
            );
          if (
            !key.length ||
            key.length > L.attributeKeyChars ||
            key.includes(NUL)
          )
            issue(
              at,
              `Keys are 1-${L.attributeKeyChars} characters without NUL.`,
            );
        }
        walk(child, at, depth + 1);
      }
    };
    walk(value, [], 1);
  };

  return z
    .preprocess(
      (value, ctx) => {
        check(value, ctx);
        return value;
      },
      z
        .record(z.string(), z.json())
        .superRefine(withinBytes(L.attributesBytes, "attributes")),
    )
    .describe(
      "Details beyond the common fields, as a JSON object in the source's own terms, e.g. an HTTP method and path or a manifest entry's format. Descriptive only. A null value means the source does not establish it.",
    );
}

export const operationEvidenceSchema = z.strictObject({
  source: z
    .enum(EVIDENCE_SOURCES)
    .describe(
      "observed = a live probe returned it; source = read in a supplied document, contract or repository; cloud = a cloud-provider API returned it; inferred = deduced, not confirmed; asserted = a person, an integration or another agent stated it.",
    ),
  ref: line(L.refChars)
    .refine((ref) => {
      const url = URL.canParse(ref) ? new URL(ref) : undefined;
      return !url?.username && !url?.password;
    }, "A reference must not carry credentials.")
    .describe(
      "Where it can be checked, without its content: a document title and section, a file path, a URL or an API call.",
    ),
  revision: line(L.revisionChars)
    .optional()
    .describe("The source's revision, version or commit, when it has one."),
  attribution: line(L.attributionChars)
    .optional()
    .describe("Who stated it in the source, e.g. its author or owning team."),
});

const evidenceField = (what: string) =>
  z
    .array(operationEvidenceSchema)
    .min(1)
    .max(L.evidenceItems)
    .superRefine(withinBytes(L.evidenceBytes, "evidence"))
    .describe(`Where the ${what} is described: at least one reference.`);

const actorsField = (description: string) =>
  z
    .array(line(L.actorChars))
    .superRefine(withinBytes(L.actorsBytes, "actors"))
    .nullable()
    .default(null)
    .describe(description);

const operationCommonFields = {
  componentRecordId: line(L.recordIdChars).describe(
    "Record id of the documented component that owns the operation.",
  ),
  canonicalKey: line(L.canonicalKeyChars)
    .optional()
    .describe(
      "The operation's stable identifier in its source, e.g. an HTTP contract's method and path or a manifest entry id. Omit when the source has none; the store then matches or issues one.",
    ),
  name: line(L.nameChars).describe("Short name of the operation."),
  kind: line(L.kindChars)
    .default(UNKNOWN_OPERATION_KIND)
    .describe(
      `Free-text kind in the source's terms. Descriptive only, and can change without changing the operation. Omit for '${UNKNOWN_OPERATION_KIND}'.`,
    ),
  intendedBehavior: text(L.intendedBehaviorChars)
    .nullable()
    .default(null)
    .describe(
      "What the operation is meant to do, as the source states it. Null when unknown.",
    ),
  actors: actorsField(
    "Who performs or calls the operation. Null when unknown; empty when the source says no one.",
  ),
  state: z.enum(OPERATION_STATES).default("active"),
};

/** Common field names; an attribute may not shadow one, in any letter case. */
export const RESERVED_ATTRIBUTE_KEYS: readonly string[] = [
  ...Object.keys(operationCommonFields),
  "attributes",
  "evidence",
  ...STORED_FIELDS,
];

export const serviceOperationFields = {
  ...operationCommonFields,
  attributes: boundedAttributesSchema(RESERVED_ATTRIBUTE_KEYS).default({}),
  evidence: evidenceField("operation"),
};

export const serviceOperationSchema = z.strictObject(serviceOperationFields);

/** What a producer supplies. */
export type ServiceOperationInput = z.input<typeof serviceOperationSchema>;
/** The validated operation, with unknown facts made explicit. */
export type ServiceOperationRecord = z.output<typeof serviceOperationSchema>;
export type OperationEvidence = z.output<typeof operationEvidenceSchema>;

export const processStepSchema = z.strictObject({
  stepId: line(L.recordIdChars).describe(
    "The step's stable id within its process; it keeps the step's identity across versions.",
  ),
  name: line(L.nameChars).describe("Short name of the step."),
  componentRecordId: line(L.recordIdChars).describe(
    "Record id of the documented component the step runs in.",
  ),
  operationId: line(L.recordIdChars)
    .optional()
    .describe(
      "Id of the component's operation the step performs. Omit when the step is known only at the component level.",
    ),
  flowRecordId: line(L.recordIdChars)
    .optional()
    .describe("Record id of an existing flow the step travels over."),
});

const processCommonFields = {
  name: line(L.nameChars).describe("Short name of the business process."),
  actors: actorsField(
    "Who takes part in the process. Null when unknown; empty when the source says no one.",
  ),
  intendedOutcome: text(L.intendedOutcomeChars)
    .nullable()
    .default(null)
    .describe(
      "What the process is meant to achieve, as the source states it. Null when unknown.",
    ),
  state: z
    .enum(OPERATION_STATES)
    .default("active")
    .describe("A retired process keeps its history."),
};

/** Common process field names; an attribute may not shadow one, in any letter case. */
export const RESERVED_PROCESS_ATTRIBUTE_KEYS: readonly string[] = [
  ...Object.keys(processCommonFields),
  "attributes",
  "evidence",
  "steps",
  ...STORED_FIELDS,
  "processId",
];

export const businessProcessFields = {
  ...processCommonFields,
  attributes: boundedAttributesSchema(RESERVED_PROCESS_ATTRIBUTE_KEYS).default(
    {},
  ),
  evidence: evidenceField("process"),
  steps: z
    .array(processStepSchema)
    .min(1)
    .max(L.processSteps)
    .superRefine(withinBytes(L.stepsBytes, "steps"))
    .superRefine((steps, ctx) => {
      const seen = new Set<string>();
      steps.forEach((step, i) => {
        if (seen.has(step.stepId))
          ctx.addIssue({
            code: "custom",
            message: "Step ids must be unique within a process.",
            path: [i, "stepId"],
          });
        seen.add(step.stepId);
      });
    })
    .describe(
      "The process's steps in the order they happen, without branching. A step may span services.",
    ),
};

/**
 * A business process: an ordered path through documented components and,
 * where known, their operations. Descriptive only.
 */
export const businessProcessSchema = z.strictObject(businessProcessFields);

export type BusinessProcessInput = z.input<typeof businessProcessSchema>;
export type BusinessProcessRecord = z.output<typeof businessProcessSchema>;
export type ProcessStep = z.output<typeof processStepSchema>;

/**
 * How a link applies: `confirmed` was reviewed for this operation or process
 * version itself; `inherited` holds for its whole component and reaches it
 * only through that component.
 */
export const LINK_SCOPES = ["confirmed", "inherited"] as const;
export type LinkScope = (typeof LINK_SCOPES)[number];

const version = z
  .number()
  .int()
  .min(1)
  .describe("The version the link was reviewed against.");

export const linkSourceSchema = z.discriminatedUnion("kind", [
  z.strictObject({
    kind: z.literal("operation"),
    operationId: line(L.recordIdChars),
    version,
  }),
  z.strictObject({
    kind: z.literal("process"),
    processId: line(L.recordIdChars),
    version,
  }),
]);

export const linkTargetSchema = z.discriminatedUnion("kind", [
  z.strictObject({
    kind: z.literal("control"),
    recordId: line(L.recordIdChars).describe("Record id of the control."),
  }),
  z.strictObject({
    kind: z.literal("threat"),
    recordId: line(L.recordIdChars).describe("Record id of the threat."),
  }),
  z.strictObject({
    kind: z.literal("objective"),
    pentestId: line(L.recordIdChars),
    targetId: line(L.recordIdChars),
    objectiveIndex: z
      .number()
      .int()
      .nonnegative()
      .describe("Zero-based position in the target's objectives."),
  }),
]);

/**
 * A reviewed link from an operation or process version to an existing
 * control, threat or pentest objective. Descriptive only: it grants no access,
 * creates no objective and marks nothing complete. A missing link means unknown.
 */
export const reviewedLinkSchema = z.strictObject({
  source: linkSourceSchema.describe(
    "The operation or process version the link was reviewed against.",
  ),
  target: linkTargetSchema.describe(
    "The existing record or objective it links to.",
  ),
  scope: z.enum(LINK_SCOPES),
  evidence: evidenceField("link"),
});

export type ReviewedLinkInput = z.input<typeof reviewedLinkSchema>;
export type ReviewedLinkRecord = z.output<typeof reviewedLinkSchema>;

/** Schema field names an issue path may show; anything else is the caller's. */
const KNOWN_FIELDS = new Set<string>([
  ...Object.keys(serviceOperationFields),
  ...Object.keys(operationEvidenceSchema.shape),
  ...Object.keys(businessProcessFields),
  ...Object.keys(processStepSchema.shape),
  ...Object.keys(reviewedLinkSchema.shape),
  ...linkSourceSchema.options.flatMap((o) => Object.keys(o.shape)),
  ...linkTargetSchema.options.flatMap((o) => Object.keys(o.shape)),
]);

function issueReason(issue: z.core.$ZodIssue): string {
  let field = "";
  for (const part of issue.path) {
    if (typeof part === "number") field += `[${part}]`;
    else {
      field += `${field ? "." : ""}${KNOWN_FIELDS.has(String(part)) ? String(part) : "?"}`;
      // Attribute keys are the caller's text.
      if (part === "attributes") break;
    }
  }
  field ||= "input";
  switch (issue.code) {
    case "invalid_type":
      return `${field} must be of type ${issue.expected}`;
    case "too_small":
      return `${field} is below its minimum of ${issue.minimum}`;
    case "too_big":
      return `${field} is above its maximum of ${issue.maximum}`;
    case "invalid_format":
      return `${field} is not in the expected format`;
    case "unrecognized_keys":
      return `${field} has a field the schema does not allow`;
    case "invalid_union":
    case "invalid_value":
      return `${field} is not one of the allowed values`;
    case "custom":
      // Only this module's refinements raise these, with messages written here.
      return `${field}: ${issue.message}`;
    default:
      return `${field} is invalid`;
  }
}

/**
 * Why an inventory input was rejected, as reasons that name only schema
 * fields and limits. Zod's own messages and paths can quote the caller's keys
 * and values, so show these, not the raw error.
 */
export function inventoryInputReasons(error: z.ZodError): string[] {
  return error.issues.map(issueReason);
}
