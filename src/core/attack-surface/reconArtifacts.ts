import { existsSync, readFileSync } from "node:fs";
import { basename, dirname } from "node:path";
import { z } from "zod";
import { EndpointSchema } from "../agents/whitebox-attack-surface/types";
import { createLogger } from "../logger/structured";
import { scopedLogger } from "../util/lazyLogger";
import type { DocumentedEndpointRecord } from "./schemas";

const log = scopedLogger(() => createLogger("whitebox-workflow"));

type ReconArtifactIssue = {
  path: PropertyKey[];
  code: string;
  message: string;
};

export type InvalidReconArtifact = {
  path: string;
  issues: ReconArtifactIssue[];
};

export class WhiteboxReconIncompleteError extends Error {
  readonly path: string;

  constructor(
    readonly artifacts: [InvalidReconArtifact, ...InvalidReconArtifact[]],
    options?: ErrorOptions,
  ) {
    super("Recon artifact failed validation", options);
    this.name = "WhiteboxReconIncompleteError";
    this.path = artifacts[0].path;
  }
}

class ReconArtifactJsonError extends Error {
  constructor(readonly path: string) {
    super("Recon artifact is not valid JSON");
  }
}

/** The artifacts `validate` reports invalid, or undefined when it passes or fails for a reason the agent cannot correct. */
export async function findInvalidReconArtifacts(
  validate: () => unknown,
): Promise<[InvalidReconArtifact, ...InvalidReconArtifact[]] | undefined> {
  try {
    await validate();
  } catch (error) {
    if (error instanceof WhiteboxReconIncompleteError) return error.artifacts;
    if (error instanceof ReconArtifactJsonError)
      return [
        {
          path: error.path,
          issues: [
            {
              path: [],
              code: "invalid_json",
              message: "File is not valid JSON",
            },
          ],
        },
      ];
    // Read and listing failures are not the agent's to correct; the final inventory check reports them.
  }
}

/**
 * Feedback on the endpoint files the run's own tool calls wrote under
 * `directory`, or undefined when every one is valid. Files siblings wrote in
 * the same directory are not this run's to correct.
 */
export async function writtenEndpointFeedback(
  directory: string,
  toolCalls: readonly { filepath?: string }[],
): Promise<string | undefined> {
  const written = new Set(
    toolCalls.flatMap(({ filepath }) =>
      filepath &&
      dirname(filepath) === directory &&
      filepath.endsWith(".json") &&
      basename(filepath) !== "app.json"
        ? [filepath]
        : [],
    ),
  );
  const artifacts = await findInvalidReconArtifacts(() => {
    const invalidArtifacts: InvalidReconArtifact[] = [];
    for (const path of written)
      if (existsSync(path))
        readReconEndpoint(readLocalReconArtifact(path), path, invalidArtifacts);
    assertValidReconArtifacts(invalidArtifacts);
  });
  return artifacts && reconArtifactFeedback(artifacts);
}

export function reconArtifactFeedback(
  artifacts: InvalidReconArtifact[],
): string {
  const problems = artifacts.flatMap(({ path, issues }) =>
    issues.map(
      (issue) =>
        `- ${path}: ${issue.path.length ? `\`${issue.path.map(String).join(".")}\`` : "the whole file"}: ${issue.message} (${issue.code})`,
    ),
  );
  return [
    "Your response was not accepted: these recon artifacts you own fail validation.",
    ...problems,
    "Rewrite each file above in place, at the same path, with corrected JSON, or delete it if it does not describe a real application or endpoint. A corrected copy at another path leaves the invalid file behind, and the response will be refused again. Then submit your response again.",
  ].join("\n");
}

export function parseReconArtifact(content: string, path: string): unknown {
  try {
    return JSON.parse(content);
  } catch {
    throw new ReconArtifactJsonError(path);
  }
}

export function readLocalReconArtifact(path: string): unknown {
  let content: string;
  try {
    content = readFileSync(path, "utf-8");
  } catch {
    throw Object.assign(new Error("Recon artifact read failed"), { path });
  }
  return parseReconArtifact(content, path);
}

export function validateReconArtifact<T>(
  parsed: z.ZodSafeParseResult<T>,
  path: string,
  invalidArtifacts: InvalidReconArtifact[],
): T | undefined {
  if (parsed.success) return parsed.data;
  const issues = parsed.error.issues.map(({ path, code, message }) => ({
    path,
    code,
    message,
  }));
  invalidArtifacts.push({ path, issues });
  log.warn("Invalid recon artifact", { path, issues });
}

export function assertValidReconArtifacts([
  first,
  ...rest
]: InvalidReconArtifact[]) {
  if (first) throw new WhiteboxReconIncompleteError([first, ...rest]);
}

const ReconEndpointRecordSchema = z
  .object({
    method: z.union([z.string(), z.array(z.string())]).nullish(),
    routePath: z.string(),
  })
  .passthrough();

export function readReconEndpoint(
  raw: unknown,
  path: string,
  invalidArtifacts: InvalidReconArtifact[],
) {
  const record = validateReconArtifact(
    ReconEndpointRecordSchema.safeParse(raw),
    path,
    invalidArtifacts,
  ) as DocumentedEndpointRecord | undefined;
  if (!record) return;
  const endpoint = validateReconArtifact(
    assetRecordToEndpoint(record),
    path,
    invalidArtifacts,
  );
  if (endpoint) return { endpoint, page: isPageEndpoint(record) };
}

/**
 * Convert a {@link DocumentedEndpointRecord} (from document_endpoint) to an
 * {@link Endpoint} (for the whitebox result schema).
 */
function assetRecordToEndpoint(record: DocumentedEndpointRecord) {
  const rawMethod = record.method;
  const method = Array.isArray(rawMethod)
    ? rawMethod.join(", ")
    : (rawMethod ?? "UNKNOWN");

  const path = record.routePath;
  const file = record.file ?? "";

  return EndpointSchema.safeParse({
    method,
    path,
    handler: record.handler ?? undefined,
    file,
    line: record.line ?? undefined,
    authRequired: record.authRequired ?? undefined,
    description: record.description ?? undefined,
    pentestObjectives: record.pentestObjectives ?? [],
    riskScore: record.riskScore ?? undefined,
    threatModel: record.threatModel ?? undefined,
    transport: record.transport ?? undefined,
    grpc: record.grpc ?? undefined,
  });
}

/**
 * Determine whether a documented endpoint record represents a web page
 * (as opposed to an API endpoint).
 */
function isPageEndpoint(record: DocumentedEndpointRecord): boolean {
  const method = record.method;
  if (typeof method === "string") {
    return method.toUpperCase() === "PAGE";
  }
  if (Array.isArray(method)) {
    return method.length === 1 && method[0].toUpperCase() === "PAGE";
  }
  return false;
}
