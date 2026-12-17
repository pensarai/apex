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

/** Checks the raw value, before Zod drops prototype keys it will not copy. */
function checkAttributes(value: unknown, ctx: z.RefinementCtx): void {
  const issue = (path: PropertyKey[], message: string) =>
    ctx.addIssue({ code: "custom", message, path, input: value });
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
        if (PROTOTYPE_KEYS.has(key)) issue(at, `'${key}' is a reserved key.`);
        else if (depth === 1 && RESERVED_KEYS.has(key.toLowerCase()))
          issue(
            at,
            `'${key}' is a common field; set it there, not in attributes.`,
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
}

const attributesSchema = z
  .preprocess(
    (value, ctx) => {
      checkAttributes(value, ctx);
      return value;
    },
    z
      .record(z.string(), z.json())
      .superRefine(withinBytes(L.attributesBytes, "attributes")),
  )
  .describe(
    "Details beyond the common fields, as a JSON object in the source's own terms, e.g. an HTTP method and path or a manifest entry's format. Descriptive only. A null value means the source does not establish it.",
  );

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

export const serviceOperationFields = {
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
  actors: z
    .array(line(L.actorChars))
    .superRefine(withinBytes(L.actorsBytes, "actors"))
    .nullable()
    .default(null)
    .describe(
      "Who performs or calls the operation. Null when unknown; empty when the source says no one.",
    ),
  state: z.enum(OPERATION_STATES).default("active"),
  attributes: attributesSchema.default({}),
  evidence: z
    .array(operationEvidenceSchema)
    .min(1)
    .max(L.evidenceItems)
    .superRefine(withinBytes(L.evidenceBytes, "evidence"))
    .describe("Where the operation is described: at least one reference."),
};

/** Common field names; an attribute may not shadow one, in any letter case. */
export const RESERVED_ATTRIBUTE_KEYS: readonly string[] = [
  ...Object.keys(serviceOperationFields),
  ...STORED_FIELDS,
];
const RESERVED_KEYS = new Set(
  RESERVED_ATTRIBUTE_KEYS.map((k) => k.toLowerCase()),
);

export const serviceOperationSchema = z.strictObject(serviceOperationFields);

/** What a producer supplies. */
export type ServiceOperationInput = z.input<typeof serviceOperationSchema>;
/** The validated operation, with unknown facts made explicit. */
export type ServiceOperationRecord = z.output<typeof serviceOperationSchema>;
export type OperationEvidence = z.output<typeof operationEvidenceSchema>;
