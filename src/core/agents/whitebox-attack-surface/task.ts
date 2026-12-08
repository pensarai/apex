import type { WhiteboxAttackSurfaceResult } from "../specialized/whiteboxAttackSurface/types";

export const WHITEBOX_FALLBACK_RESULT: WhiteboxAttackSurfaceResult = {
  repoType: "unknown",
  packageManager: "unknown",
  apps: [],
  summary: {
    totalApps: 0,
    totalPages: 0,
    totalApiEndpoints: 0,
    totalPentestObjectives: 0,
  },
};

/**
 * Thrown when the model called `submit_results` but no attempt ever passed
 * schema validation, so the whitebox attack surface agent has no captured
 * result. Failing loud lets the caller retry or surface the error instead of
 * silently proceeding on an empty attack surface.
 */
export class WhiteboxSubmitValidationError extends Error {
  constructor() {
    super(
      "Whitebox attack surface recon called submit_results but no attempt passed " +
        "schema validation — refusing to silently return an empty attack surface. " +
        "The run should be retried.",
    );
    this.name = "WhiteboxSubmitValidationError";
  }
}

/**
 * Decide the final result once the run ends. Kept pure so the fail-loud vs.
 * empty-fallback decision is unit-testable without a live stream:
 * - a captured (validated) result is returned as-is;
 * - a `submit_results` call that never validated fails loud;
 * - a run where the model genuinely never submitted returns the empty fallback.
 */
export function finalizeWhiteboxResult(
  capturedResult: WhiteboxAttackSurfaceResult | null,
  submitAttempted: boolean,
): WhiteboxAttackSurfaceResult {
  if (capturedResult !== null) return capturedResult;
  if (submitAttempted) throw new WhiteboxSubmitValidationError();
  return WHITEBOX_FALLBACK_RESULT;
}

export function buildWhiteboxPrompt(
  codebasePath: string,
  domains?: string[],
  operatorPrompt?: string,
): string {
  const domainSection = domains?.length
    ? `\n## Known Domains
The following domains are **hints for association only** — they are known to be operated by the target and should be set on the \`domain\` field of \`document_app\` when you can determine which domain serves a given app.

**IMPORTANT — these domains DO NOT define the scope of discovery:**
- Discover and document **every** app/service/cloud resource defined in the codebase, regardless of whether it maps to one of these domains.
- Apps with no known public domain (internal services, background workers, staging-only apps, functions, admin tools, etc.) MUST still be documented. Leave \`domain\` unset or use the canonical resource URL for cloud resources.
- Do NOT filter out apps, endpoints, subdomains, or cloud resources because they don't appear to belong to one of these domains.
- Do NOT skip directories, packages, or services because they "look unrelated" to the listed domains.

Known domains:
${domains.map((d) => `- ${d}`).join("\n")}
`
    : "";
  const operatorGuidanceBlock = operatorPrompt
    ? `\n## Operator Guidance\n${operatorPrompt}\n`
    : "";

  return `# Whitebox Attack Surface Analysis

## Codebase
- **Path:** ${codebasePath}
${domainSection}${operatorGuidanceBlock}
## Task
Analyze this codebase and produce a complete attack surface map:
1. Identify the repo type and package manager
2. Discover all apps/services
3. Discover cloud resources and external infrastructure referenced in the code (S3 buckets, cloud storage, CDN origins, etc.) — document these as apps with the appropriate type
4. For each app, find all web pages and API endpoints (including gRPC methods — set \`transport\` and \`grpc\` on those endpoints so downstream testing uses the gRPC methodology instead of treating the wire path as HTTP)
5. For each endpoint, generate pentest objectives
6. **Before submitting**, perform the Phase 3 coverage double-check from the system prompt — re-scan workspace roots, framework configs, Dockerfiles, IaC, and CI/deploy configs for apps you may have missed on the first pass, and document any that were missed.

Use \`spawn_coding_agent\` to delegate app-level analysis for higher fidelity.

When finished, call \`submit_results\` with the complete structured output. Do NOT call \`submit_results\` until you have explicitly completed the coverage double-check.

Begin now.`;
}
