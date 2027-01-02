import { z } from "zod";

export const EVIDENCE_SOURCES = [
  "observed",
  "source",
  "cloud",
  "inferred",
  "asserted",
] as const;
export type EvidenceSource = (typeof EVIDENCE_SOURCES)[number];

export const BOUNDARY_KINDS = [
  "edge-network",
  "cloud-account",
  "region",
  "vpc",
  "subnet",
  "third-party",
  "user-device",
] as const;

export const COMPONENT_KINDS = [
  "application",
  "client",
  "entrypoint",
  "compute",
  "database",
  "cache",
  "queue",
  "object-store",
  "message-broker",
  "proxy",
  "identity-provider",
  "llm-provider",
  "saas",
] as const;

export const CONTROL_KINDS = [
  "waf",
  "ip-allowlist",
  "geo-block",
  "security-group",
  "network-isolation",
  "origin-secret",
  "authentication",
  "authorization",
  "tenant-isolation",
  "rate-limit",
  "encryption",
  "secret-management",
  "iam-policy",
  "input-validation",
  "logging",
] as const;

export const THREAT_CATEGORIES = [
  "spoofing",
  "tampering",
  "repudiation",
  "information-disclosure",
  "denial-of-service",
  "elevation-of-privilege",
] as const;

export const evidenceSchema = z
  .array(
    z.object({
      source: z
        .enum(EVIDENCE_SOURCES)
        .describe(
          "observed = a live probe returned it; source = read in a connected repository (IaC, config, code); cloud = a cloud-provider API returned it; inferred = deduced, not confirmed; asserted = a person, an integration or another agent (such as a pentest) told us, recon has not verified it (never tag your own findings asserted)",
        ),
      detail: z
        .string()
        .describe(
          "What this reference shows and why that supports the record: the exact setting, rule, check or response, with its value, and what it means for the claim. A reader should be able to judge the claim from this entry without reopening the reference; a summary of a file does not do that. State the result from this reference alone. For a live probe, record the host, protocol, ports actually tested and returned state. open|filtered is inconclusive. Put facts from config or inventory in separate source or cloud entries. For inferred, say what you deduced it from and what would confirm it.",
        ),
      ref: z
        .string()
        .optional()
        .describe(
          "Where the evidence came from, as narrowly as you can name it: the file path with the function, resource or config key; the URL; the cloud resource id or API call.",
        ),
    }),
  )
  .min(1)
  .describe(
    "At least one piece of evidence. Never claim 'cloud' unless a cloud API returned it.",
  );

/** Who told us a record is true, when recon has not verified it; `agent` is an agent run such as a pentest. */
export const assertedBySchema = z.object({
  type: z.enum(["user", "apiKey", "agent"]),
  id: z.string(),
  name: z.string(),
  createdBy: z.string().optional(),
});
export type AssertedBy = z.infer<typeof assertedBySchema>;

/** Absent means active. Retired records are gone; excluded ones are out of the map and testing but still known. */
export const recordStatusSchema = z.enum(["retired", "excluded"]);
export type RecordStatus = z.infer<typeof recordStatusSchema>;

// What an agent writes for each kind, shared by the document_* tools and the stored records.
export const boundaryFields = {
  name: z
    .string()
    .describe(
      "Unique boundary name, e.g. 'AWS production account', 'Console VPC', 'Private subnets'.",
    ),
  kind: z.enum(BOUNDARY_KINDS),
  provider: z.string().optional().describe("e.g. 'aws', 'cloudflare', 'gcp'."),
  parent: z
    .string()
    .optional()
    .describe("Name of an already-documented boundary this one sits inside."),
  description: z.string().optional(),
};
export const componentFields = {
  name: z
    .string()
    .describe(
      "Unique component name, e.g. 'Pensar Console (web)', 'Aurora PostgreSQL', 'api.example.com'.",
    ),
  kind: z.enum(COMPONENT_KINDS),
  boundary: z
    .string()
    .describe("Name of the documented boundary its compute or data lives in."),
  tech: z
    .string()
    .optional()
    .describe(
      "Technology, e.g. 'Next.js 16 on Lambda', 'Aurora PostgreSQL 16 behind RDS Proxy'.",
    ),
  exposure: z
    .enum(["public", "private", "unknown"])
    .describe(
      "public = reachable from the internet; private = only from inside its boundary.",
    ),
  endpoints: z
    .array(z.string())
    .optional()
    .describe(
      "Hostnames or URLs it answers on; for a client, the URL schemes and app links it handles (e.g. 'example://pay').",
    ),
  usedBy: z
    .array(z.string())
    .optional()
    .describe(
      "Names of documented application components that depend on this one. Omit for applications.",
    ),
  repository: z
    .string()
    .optional()
    .describe(
      "Connected repository whose source backs or defines this component, when confirmed by reading it.",
    ),
  description: z.string().optional(),
  atStake: z
    .string()
    .describe(
      "What this component holds or does that is worth attacking — the data, credentials, privileges, money, or trust an attacker gains by compromising it. Concrete, not generic.",
    ),
  crownJewel: z
    .string()
    .optional()
    .describe(
      "Set when this component holds or guards a crown jewel: the name of that crown jewel, the same on every component that holds or guards it, e.g. 'Customer tenant data', 'Cloud account credentials', 'Deploy authority'. The threat model is checked for a hypothesis from every attacker profile toward each one.",
    ),
  trustAssumptions: z
    .array(z.string())
    .describe(
      "What this component trusts without verifying: callers in a security group, a header set by a proxy, a token's claims, content it ingests, an upstream service. One assumption per entry; empty only when it truly trusts nothing.",
    ),
  businessLogic: z
    .string()
    .optional()
    .describe(
      "For applications: what it does, its actors, and its sensitive operations, fusing wire observations with source. Markdown.",
    ),
  artifact: z
    .object({
      id: z.string(),
      name: z.string().optional(),
      platform: z.enum(["android", "ios"]).optional(),
    })
    .optional()
    .describe(
      "For a client mapped from an uploaded artifact: the id of that artifact in the run's client artifacts, copied exactly. name and platform are for display.",
    ),
  members: z
    .array(z.string())
    .optional()
    .describe("For a collapsed group (e.g. 12 queues), the member names."),
};
export const flowFields = {
  from: z
    .string()
    .describe("Name of the documented component traffic originates from."),
  to: z.string().describe("Name of the documented component it reaches."),
  label: z
    .string()
    .describe(
      "Short protocol or purpose, e.g. 'HTTPS', 'RDS Proxy', 'enqueue jobs'.",
    ),
  carries: z
    .string()
    .optional()
    .describe(
      "What moves over it and what the caller presents: the data, and the credential or identity the receiver checks.",
    ),
};
export const controlFields = {
  name: z
    .string()
    .describe(
      "Unique control name, e.g. 'API WAF', 'Aurora security group', 'Workspace authorization in server actions'.",
    ),
  kind: z.enum(CONTROL_KINDS),
  appliesTo: z
    .array(z.string())
    .min(1)
    .describe(
      "Names of the documented boundaries and components it is enforced on.",
    ),
  protects: z
    .string()
    .describe("What it is meant to stop or guarantee, concretely."),
  gaps: z
    .string()
    .optional()
    .describe(
      "Where it does not apply, what can route around it, what it trusts, or weaknesses observed. Omit only when you found none.",
    ),
};
export const controlStateSchema = z
  .enum(["holds", "gap", "unknown"])
  .describe(
    "What the evidence shows about the controls that should stop it. holds = you read the check and it covers this path, so the threat is a test that the control holds; gap = you saw the control missing, bypassable or not applied on this path; unknown = you could not tell from what you read.",
  );
/** Who the attacker is and where they start. */
export const THREAT_ACTORS = [
  "external-unauthenticated",
  "authenticated-user",
  "other-tenant",
  "privileged-insider",
  "compromised-component",
  "third-party",
] as const;
export const threatActorSchema = z
  .enum(THREAT_ACTORS)
  .describe(
    "The attacker profile the threat starts from. external-unauthenticated = the internet, no account; authenticated-user = an ordinary signed-in user acting inside their own tenant, beyond their role; other-tenant = a user of one tenant reaching another's; privileged-insider = an admin, operator, employee or support user misusing or having lost what they hold; compromised-component = an attacker already in control of an interior component, workload, sandbox or its credentials; third-party = a vendor, integration, dependency or content the system ingests from outside.",
  );
export const threatFields = {
  component: z
    .string()
    .describe("Exact name of the documented component the threat targets."),
  title: z
    .string()
    .describe(
      "Short, specific title, unique within the component, that starts with the business user flow it belongs to, e.g. 'Account settings: read any account through legacy v1 IDs'.",
    ),
  category: z.enum(THREAT_CATEGORIES),
  entryPoint: z
    .string()
    .describe(
      "Where the attack starts, concretely enough to send a request to: a host plus method and route, and the parameter, header, cookie, or field involved — e.g. 'POST https://app.example.com/api/v1/orders, body.accountId'. For a non-HTTP surface: the queue, bucket, function URL, or API call.",
    ),
  routes: z
    .array(z.string())
    .optional()
    .describe(
      "For a weakness that repeats across routes — object ownership, role or function-level checks, mass assignment, one injection family — every route it must be checked on, from routers, handlers, server actions, API specs and observed client bundles and responses, each as method plus path with :param placeholders (e.g. 'PUT /api/Addresses/:id'). The pentest checks each resource's routes as its own objective, so a route left off is not tested. Omit for a threat with one entry point.",
    ),
  volumetric: z
    .boolean()
    .optional()
    .describe(
      "True when testing it needs high request volume: brute force, credential stuffing, flooding, or getting past a rate limit.",
    ),
  actor: threatActorSchema.optional(),
  assumption: z
    .string()
    .optional()
    .describe(
      "The assumption the system relies on that this threat puts to the test, in one sentence: the boundary that is assumed to hold, or the trust nobody wrote down, e.g. 'Only the API can write to the jobs queue' or 'Every preview stage is isolated from the others' network'.",
    ),
  scenario: z
    .string()
    .describe(
      "The hypothesis: who does what, through which entry point and flow, relying on which trust assumption or control gap, to get what — in terms of this system. Name the trust boundaries the flow crosses. It is a risk to be tested, not a finding: it does not have to be proven, and where a step is a guess, say so.",
    ),
  attackSteps: z
    .array(z.string())
    .min(2)
    .describe(
      "The attack in order, one action per step, as a tester would carry it out: what to request or do, with which values, and what each step yields for the next.",
    ),
  preconditions: z
    .array(z.string())
    .describe(
      "What the attacker needs: network position, an account, a leaked key, a victim action. Empty when anyone on the internet can do it.",
    ),
  impact: z
    .string()
    .describe(
      "What is lost and how widely: whose data, which privileges, how much money or availability.",
    ),
  severity: z
    .enum(["critical", "high", "medium", "low"])
    .describe(
      "How bad it is if it holds, from the impact: critical for cross-tenant data, account takeover, or code execution; high for one tenant's sensitive data or privileged actions; medium for limited data or abuse; low for minor disclosure.",
    ),
  likelihood: z.enum(["low", "medium", "high"]),
  likelihoodRationale: z
    .string()
    .describe(
      "Why that likelihood: exposure, ease, what stands in the way, whether it was confirmed.",
    ),
  controlState: controlStateSchema.optional(),
  controls: z
    .array(z.string())
    .describe(
      "Names of documented controls that should stop it — the threat usually exploits their gaps. Empty only when no documented control stands in the way; then say so in likelihoodRationale.",
    ),
  verification: z
    .string()
    .describe(
      "How a pentest confirms it without causing harm: the request(s) to send and the response, data, or side effect that proves the threat holds — and what result shows it does not.",
    ),
};

/** A route through the system: free prose, attached to no single component. */
export const attackPathFields = {
  title: z
    .string()
    .describe(
      "Short, specific title, unique among attack paths, naming where the path starts and what it reaches, e.g. 'Internet to customer credentials through a prompt-injected scan sandbox'.",
    ),
  actor: threatActorSchema,
  crownJewel: z
    .string()
    .describe(
      "What the path ends at, in the words the map uses for that crown jewel.",
    ),
  path: z
    .string()
    .describe(
      "The whole route in prose, from where the attacker starts to the crown jewel: each hop in order, naming the documented components and flows it moves through, the boundary each hop crosses, the assumption or control that hop depends on, how each foothold is gained and how the attacker moves laterally from it. It is a hypothesis for the pentest to test, not a finding: where a hop is a guess, say so, and say which hop is the weakest.",
    ),
};

const recordBase = {
  id: z.string(),
  evidence: evidenceSchema,
  assertedBy: assertedBySchema.optional(),
  status: recordStatusSchema.optional(),
  retiredReason: z.string().optional(),
  conflicts: z.array(z.string()).optional(),
  agentFields: z.array(z.string()).optional(),
  recordedAt: z.string().optional(),
  recordedSeq: z.number().int().nonnegative().optional(),
  sessionId: z.string().optional(),
  /** The session that first wrote the record; `sessionId` is the one that wrote this version. */
  createdBy: z.string().optional(),
  /** What an independent verifier found when it checked the record against its cited sources. Cleared when the record changes. */
  check: z
    .object({
      verdict: z.enum(["confirmed", "contradicted", "inconclusive"]),
      reason: z.string(),
      /** A detail of the wording the verifier would correct; it does not change the verdict. */
      note: z.string().optional(),
      checkedAt: z.string(),
    })
    .optional(),
};

/** Stored shape of each record kind: the written fields, plus the ids its name references resolve to. */
export const boundaryRecordSchema = z.object({
  ...recordBase,
  ...boundaryFields,
  parentId: z.string().optional(),
});
export const componentRecordSchema = z.object({
  ...recordBase,
  ...componentFields,
  boundaryId: z.string(),
  usedByIds: z.array(z.string()).optional(),
});
export const flowRecordSchema = z.object({
  ...recordBase,
  ...flowFields,
  fromId: z.string(),
  toId: z.string(),
});
export const controlRecordSchema = z.object({
  ...recordBase,
  ...controlFields,
  appliesToIds: z.array(z.string()),
});
export const threatRecordSchema = z.object({
  ...recordBase,
  ...threatFields,
  componentId: z.string(),
  controlIds: z.array(z.string()).optional(),
});
export const attackPathRecordSchema = z.object({
  ...recordBase,
  ...attackPathFields,
});
