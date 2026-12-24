import { z } from "zod";
import {
  RiskScoreBreakdownSchema,
  RiskScoreSchema,
} from "../agents/whitebox-attack-surface/types";
import {
  EndpointTransportEnum,
  GrpcEndpointMetadataSchema,
} from "./grpcSchema";

export type {
  RiskScore,
  RiskScoreBreakdown,
} from "../agents/whitebox-attack-surface/types";
export { RiskScoreBreakdownSchema, RiskScoreSchema };

/**
 * Shared schemas for attack surface agent tools.
 * These schemas are exported for use by external consumers (e.g., Console integration)
 * to validate and type persistence callbacks without duplicating schema definitions.
 */

/**
 * Risk level enum
 */
export const RiskLevelEnum = z.enum(["LOW", "MEDIUM", "HIGH", "CRITICAL"]);

/**
 * Schema for pentest target in attack surface report
 */
export const PentestTargetSchema = z.object({
  target: z.string().describe("Target URL, IP, or domain"),
  objective: z.string().describe("Pentest objective for this target"),
  rationale: z.string().describe("Why this target needs deep testing"),
  authenticationInfo: z
    .object({
      method: z.string(),
      details: z.string(),
      credentials: z.string().optional(),
      cookies: z.string().optional(),
      headers: z.string().optional(),
    })
    .optional(),
});

/**
 * Schema for attack surface summary
 */
export const AttackSurfaceSummarySchema = z.object({
  totalAssets: z.number(),
  totalDomains: z.number(),
  analysisComplete: z.boolean(),
});

/**
 * Schema for create_attack_surface_report tool input
 */
export const AttackSurfaceReportSchema = z.object({
  summary: AttackSurfaceSummarySchema.describe("Summary statistics"),
  discoveredAssets: z
    .array(z.string())
    .describe(
      "List of discovered assets with descriptions. Format: 'example.com - Web server (nginx) - Ports 80,443'",
    ),
  targets: z
    .array(PentestTargetSchema)
    .describe("ALL targets for deep penetration testing"),
  keyFindings: z.preprocess(
    (val) => (Array.isArray(val) ? val : [val]),
    z
      .array(z.string())
      .describe(
        "Key findings from reconnaissance. Format: '[SEVERITY] Finding description'",
      ),
  ),
});

// ---------------------------------------------------------------------------
// document_app / document_endpoint schemas
// ---------------------------------------------------------------------------

/**
 * Application types for document_app tool
 */
export const AppTypeEnum = z.enum([
  "web_application",
  "api",
  "full_stack",
  "domain",
  "subdomain",
  "database",
  "cloud_resource",
  "storage",
]);

/** Each endpoint type and when to use it; add a type here and every consumer picks it up. */
export const ENDPOINT_TYPES = {
  "api-endpoint":
    "an HTTP API route (REST, GraphQL, RPC); a gRPC method is still 'api-endpoint', with `transport` set to mark it gRPC",
  "web-endpoint": "a page or view a browser loads, with method 'PAGE'",
  asset:
    "a cloud resource's access pattern (bucket URL, ARN, queue URL), not the base domain",
} as const;

export const EndpointTypeEnum = z.enum(
  Object.keys(ENDPOINT_TYPES) as [
    keyof typeof ENDPOINT_TYPES,
    ...(keyof typeof ENDPOINT_TYPES)[],
  ],
);

export const ENDPOINT_TYPE_GUIDE = Object.entries(ENDPOINT_TYPES)
  .map(([type, use]) => `'${type}': ${use}`)
  .join("; ");

export type {
  EndpointTransport,
  GrpcEndpointMetadata,
} from "./grpcSchema";
// Transport is orthogonal to endpointType — a gRPC method is still an
// `api-endpoint`, carried over a non-http transport.
export {
  EndpointTransportEnum,
  GrpcEndpointMetadataSchema,
  GrpcStreamingTypeEnum,
} from "./grpcSchema";

/**
 * Schema for document_app tool input
 */
export const DocumentAppSchema = z.object({
  appName: z
    .string()
    .describe(
      "Unique name for the application (e.g., 'Main Web App', 'Admin API', 'api.example.com')",
    ),
  appType: AppTypeEnum.describe("Type of application discovered"),
  description: z
    .string()
    .describe(
      "Detailed description of the application including what it is and why it's relevant",
    ),
  framework: z
    .string()
    .optional()
    .describe(
      "Technology framework or stack (e.g., 'Next.js', 'Express + React', 'Django')",
    ),
  technology: z
    .array(z.string())
    .optional()
    .describe("Technology stack (e.g., ['Node.js', 'Express', 'MongoDB'])"),
  authentication: z
    .string()
    .optional()
    .describe("Authentication type if known"),
  notes: z.string().optional().describe("Additional notes or observations"),
  domain: z
    .string()
    .optional()
    .describe(
      "Base URL / domain this application is associated with (e.g., 'https://example.com'). " +
        "Used to map applications to monitored domains. " +
        "For cloud resources set this to the canonical resource URL " +
        "(e.g., 'https://bucket-name.s3.amazonaws.com').",
    ),
});

/**
 * Schema for document_app record (includes metadata added during documentation)
 */
export const DocumentedAppRecordSchema = DocumentAppSchema.extend({
  discoveredAt: z.string().describe("ISO timestamp when app was discovered"),
  sessionId: z.string().describe("Session ID where app was discovered"),
  target: z.string().describe("Target being analyzed when app was found"),
});

/**
 * Schema for document_endpoint tool input
 */
export const DocumentEndpointSchema = z.object({
  appName: z
    .string()
    .describe(
      "Name of the parent application this endpoint belongs to. " +
        "Must match the appName used in a prior document_app call.",
    ),
  routePath: z
    .string()
    .describe(
      "The endpoint's unique identity — its HTTP route or access pattern. " +
        "This is the URL path a client requests, NOT a source-file path. " +
        "Examples: '/api/users', '/dashboard', '/auth/login', " +
        "'/{objectKey}?X-Amz-Signature=...', 'arn:aws:s3:::bucket-name'. " +
        "For cloud-resource endpoints (endpointType 'asset') use the specific " +
        "access pattern, not the base domain URL (which is stored on the parent " +
        "application). The route path is the endpoint's display identity — there " +
        "is no separate name field.",
    ),
  endpointType: EndpointTypeEnum.describe(ENDPOINT_TYPE_GUIDE),
  transport: EndpointTransportEnum.optional().describe(
    "Wire transport. Omit or 'http' for normal endpoints. Set 'grpc' " +
      "(or 'grpc_web' / 'connect') for a gRPC method and populate `grpc`.",
  ),
  grpc: GrpcEndpointMetadataSchema.optional().describe(
    "gRPC attributes — required when transport is a gRPC variant. Put the " +
      "wire path '/package.Service/Method' in `routePath`; do not glue on a host.",
  ),
  description: z
    .string()
    .describe("Detailed description of the endpoint including what it does"),
  method: z
    .union([z.string(), z.array(z.string())])
    .optional()
    .describe(
      "HTTP method(s) supported (e.g., 'GET', 'POST', or ['GET', 'POST', 'DELETE']). " +
        "Use 'PAGE' for web pages/views.",
    ),
  handler: z
    .string()
    .optional()
    .describe("Handler function or component name (whitebox analysis)"),
  file: z
    .string()
    .optional()
    .describe(
      "Source-code file where this endpoint is defined, e.g. 'src/routes/users.ts'. " +
        "This is the source-code location, NOT the HTTP route — the HTTP route " +
        "belongs in 'routePath'.",
    ),
  line: z
    .number()
    .optional()
    .describe("Line number in the source file (whitebox analysis)"),
  authRequired: z
    .boolean()
    .optional()
    .describe("Whether authentication appears to be required"),
  authentication: z
    .string()
    .optional()
    .describe("Authentication details if known"),
  riskLevel: z
    .preprocess((val) => {
      if (typeof val === "string") {
        const upper = val.toUpperCase();
        if (upper.includes("CRITICAL")) return "CRITICAL";
        if (upper.includes("HIGH")) return "HIGH";
        if (upper.includes("MEDIUM")) return "MEDIUM";
        if (upper.includes("LOW")) return "LOW";
      }
      return val;
    }, RiskLevelEnum)
    .describe("Risk level: LOW-CRITICAL (exposed/sensitive)"),
  notes: z
    .string()
    .optional()
    .describe("Additional notes or observations about the endpoint"),
  pentestObjectives: z
    .array(z.string())
    .optional()
    .describe(
      "Flattened markdown strings — one per adversarial test objective — derived from the " +
        "endpoint analysis. Each objective embeds title, hypothesis, prerequisites, setup, " +
        "procedure, and success signal in a single block.",
    ),
  businessLogic: z
    .string()
    .optional()
    .describe(
      "Comprehensive business-logic model describing what the endpoint does, its actors, " +
        "data flow, invariants, trust boundaries, and analysis gaps.",
    ),
  threatModel: z
    .string()
    .optional()
    .describe(
      "Comprehensive threat model grounded in the business logic, covering attacker profiles, " +
        "attack vectors (with entry points, mechanisms, signals, likelihood, and impact), and " +
        "risk assessment.",
    ),
});

/**
 * Schema for document_endpoint record (includes metadata added during documentation)
 */
export const DocumentedEndpointRecordSchema = DocumentEndpointSchema.extend({
  discoveredAt: z
    .string()
    .describe("ISO timestamp when endpoint was discovered"),
  sessionId: z.string().describe("Session ID where endpoint was discovered"),
  target: z.string().describe("Target being analyzed when endpoint was found"),
  riskScore: RiskScoreSchema.optional().describe(
    "Computed risk score with breakdown",
  ),
});

// Type exports
export type EndpointType = z.infer<typeof EndpointTypeEnum>;
export type RiskLevel = z.infer<typeof RiskLevelEnum>;
export type DocumentedAppRecord = z.infer<typeof DocumentedAppRecordSchema>;
export type DocumentEndpointInput = z.infer<typeof DocumentEndpointSchema>;
export type DocumentedEndpointRecord = z.infer<
  typeof DocumentedEndpointRecordSchema
>;
export type PentestTarget = z.infer<typeof PentestTargetSchema>;
export type AttackSurfaceSummary = z.infer<typeof AttackSurfaceSummarySchema>;
export type AttackSurfaceReport = z.infer<typeof AttackSurfaceReportSchema>;
