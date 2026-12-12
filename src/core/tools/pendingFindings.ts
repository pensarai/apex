/**
 * Findings a run tried to document and could not. A failed
 * `document_vulnerability` call leaves its details only in conversation
 * history, which context compaction summarizes away; this buffer keeps the
 * reproducing request so the agent can resubmit it afterwards, and so a
 * candidate that never gets documented is still reported when the run ends.
 */

import { z } from "zod";
import { isSensitiveHeaderName } from "../http/types";
import { redactSecretValues } from "./executeCommand";
import { type HttpPocRequest, httpPocRequestSchema } from "./httpPoc";

const MAX_CANDIDATES = 20;
const MAX_TITLE_CHARS = 300;
const MAX_URL_CHARS = 2_000;
const MAX_REASON_CHARS = 2_000;
const MAX_EVIDENCE_CHARS = 2_000;
const MAX_POC_CHARS = 8_000;
const MAX_REQUESTS = 10;
const MAX_HEADERS = 30;
const MAX_HEADER_NAME_CHARS = 100;
const MAX_EXPECT_CHARS = 500;
/** Body and header-value caps, tightened in turn until a candidate fits. */
const REQUEST_CAPS = [
  { body: 4_000, header: 1_000 },
  { body: 1_000, header: 300 },
  { body: 200, header: 100 },
];
/** Budget for one serialized candidate, so several fit in the continuation. */
const MAX_CANDIDATE_CHARS = 24_000;
/** Budget for the candidates a run returns, which a parent agent may read in full. */
const MAX_REPORT_CHARS = 60_000;
/** Budget for the whole continuation block, so it cannot crowd out the resumed prompt. */
const MAX_CONTINUATION_CHARS = 60_000;

export const pendingFindingCandidateSchema = z.object({
  title: z.string(),
  endpoint: z.string(),
  /** The selected assessment target that owns the candidate, when one was named. */
  targetId: z.string().optional(),
  vulnerabilityClass: z.string().optional(),
  evidence: z.string(),
  pocType: z.enum(["bash", "python", "javascript", "http"]),
  /** The reproducing requests of an HTTP PoC. */
  pocRequests: z.array(httpPocRequestSchema).optional(),
  /** The reproducing script of a script PoC. */
  pocContent: z.string().optional(),
  /** Why the last `document_vulnerability` attempt failed. */
  failureReason: z.string(),
});
export type PendingFindingCandidate = z.infer<
  typeof pendingFindingCandidateSchema
>;

/** What an orchestrator needs to know about a candidate without its PoC. */
export type PendingFindingSummary = Pick<
  PendingFindingCandidate,
  "title" | "endpoint" | "targetId" | "failureReason"
>;

function cap(text: string, max: number): string {
  return text.length <= max
    ? text
    : `${text.slice(0, max)}…[truncated ${text.length - max} chars]`;
}

function size(value: unknown): number {
  return JSON.stringify(value).length;
}

function capRequest(
  request: HttpPocRequest,
  caps: (typeof REQUEST_CAPS)[number],
): HttpPocRequest {
  return {
    ...request,
    method: cap(request.method, MAX_HEADER_NAME_CHARS),
    url: cap(request.url, MAX_URL_CHARS),
    ...(request.headers && {
      headers: Object.fromEntries(
        Object.entries(request.headers)
          .slice(0, MAX_HEADERS)
          .map(([name, value]) => [
            cap(name, MAX_HEADER_NAME_CHARS),
            cap(value, caps.header),
          ]),
      ),
    }),
    ...(request.body !== undefined && { body: cap(request.body, caps.body) }),
    ...(request.expectBodyContains !== undefined && {
      expectBodyContains: cap(request.expectBodyContains, MAX_EXPECT_CHARS),
    }),
    ...(request.expectHeaderContains !== undefined && {
      expectHeaderContains: cap(request.expectHeaderContains, MAX_EXPECT_CHARS),
    }),
  };
}

/** Caps every field, then tightens the requests until the candidate fits its budget. */
function bound(candidate: PendingFindingCandidate): PendingFindingCandidate {
  const base: PendingFindingCandidate = {
    ...candidate,
    title: cap(candidate.title.trim(), MAX_TITLE_CHARS),
    endpoint: cap(candidate.endpoint, MAX_URL_CHARS),
    ...(candidate.targetId !== undefined && {
      targetId: cap(candidate.targetId, MAX_TITLE_CHARS),
    }),
    ...(candidate.vulnerabilityClass !== undefined && {
      vulnerabilityClass: cap(candidate.vulnerabilityClass, MAX_TITLE_CHARS),
    }),
    evidence: cap(candidate.evidence, MAX_EVIDENCE_CHARS),
    failureReason: cap(candidate.failureReason, MAX_REASON_CHARS),
    ...(candidate.pocContent !== undefined && {
      pocContent: cap(candidate.pocContent, MAX_POC_CHARS),
    }),
  };
  if (!candidate.pocRequests) return base;
  const requests = candidate.pocRequests.slice(0, MAX_REQUESTS);
  for (const caps of REQUEST_CAPS) {
    const bounded = {
      ...base,
      pocRequests: requests.map((request) => capRequest(request, caps)),
    };
    if (size(bounded) <= MAX_CANDIDATE_CHARS) return bounded;
  }
  // Still too large at the tightest caps: keep the leading requests that fit.
  const kept = requests.map((request) => capRequest(request, REQUEST_CAPS[2]));
  while (
    kept.length > 0 &&
    size({ ...base, pocRequests: kept }) > MAX_CANDIDATE_CHARS
  )
    kept.pop();
  return { ...base, pocRequests: kept };
}

/** Redacts every string value; keys are left alone. */
function redactStrings<T>(value: T, secretValues?: string[]): T {
  if (typeof value === "string")
    return redactSecretValues(value, secretValues) as T;
  if (Array.isArray(value))
    return value.map((item) => redactStrings(item, secretValues)) as T;
  if (value && typeof value === "object")
    return Object.fromEntries(
      Object.entries(value).map(([name, item]) => [
        name,
        redactStrings(item, secretValues),
      ]),
    ) as T;
  return value;
}

/** Credentials picked up at runtime are not in the secret list, so they go by header name. */
function withoutCredentialHeaders(
  candidate: PendingFindingCandidate,
): PendingFindingCandidate {
  if (!candidate.pocRequests) return candidate;
  return {
    ...candidate,
    pocRequests: candidate.pocRequests.map((request) =>
      request.headers
        ? {
            ...request,
            headers: Object.fromEntries(
              Object.entries(request.headers).map(([name, value]) => [
                name,
                isSensitiveHeaderName(name) ? "[REDACTED]" : value,
              ]),
            ),
          }
        : request,
    ),
  };
}

/** A candidate cut down to what identifies it, small enough that 20 fit the report budget. */
function withoutDetails(
  candidate: PendingFindingCandidate,
): PendingFindingCandidate {
  const { pocRequests: _, pocContent: __, ...rest } = candidate;
  return {
    ...rest,
    endpoint: cap(rest.endpoint, MAX_TITLE_CHARS),
    evidence: cap(rest.evidence, MAX_TITLE_CHARS),
    failureReason: cap(rest.failureReason, MAX_TITLE_CHARS),
  };
}

/** A candidate without its PoC, for a tool result. */
export function summarizePendingFinding(
  candidate: PendingFindingCandidate,
): PendingFindingSummary {
  return {
    title: candidate.title,
    endpoint: candidate.endpoint,
    ...(candidate.targetId !== undefined && { targetId: candidate.targetId }),
    failureReason: cap(candidate.failureReason.split("\n")[0], MAX_TITLE_CHARS),
  };
}

/** Selected targets can share a title, so the target is part of the identity. */
function key(title: string, targetId?: string): string {
  return JSON.stringify([targetId ?? null, cap(title.trim(), MAX_TITLE_CHARS)]);
}

export class PendingFindings {
  private readonly candidates = new Map<string, PendingFindingCandidate>();
  private readonly documented = new Set<string>();
  private everRecorded = false;

  /**
   * Records a failed attempt, replacing any earlier one for the same target
   * and title. A failed re-submission of a documented finding is not a candidate.
   */
  record(candidate: PendingFindingCandidate, secretValues?: string[]): void {
    // Redact before truncating: a cut through a secret would leave a fragment
    // that no longer matches.
    const bounded = bound(redactStrings(candidate, secretValues));
    const id = key(bounded.title, bounded.targetId);
    if (this.documented.has(id)) return;
    this.everRecorded = true;
    // Re-insert so the most recent attempt is last and the oldest is evicted first.
    this.candidates.delete(id);
    this.candidates.set(id, bounded);
    while (this.candidates.size > MAX_CANDIDATES) {
      const oldest = this.candidates.keys().next().value;
      if (oldest === undefined) break;
      this.candidates.delete(oldest);
    }
  }

  /** Drops a candidate that was ruled out. */
  resolve(title: string, targetId?: string): void {
    this.candidates.delete(key(title, targetId));
  }

  /** Drops a documented candidate and keeps it from becoming pending again. */
  markDocumented(title: string, targetId?: string): void {
    const id = key(title, targetId);
    this.documented.add(id);
    this.candidates.delete(id);
  }

  /** The exact candidates, for the agent that has to replay them. */
  list(): PendingFindingCandidate[] {
    return [...this.candidates.values()];
  }

  /**
   * The candidates as they leave the agent: without credential header values,
   * and within one budget. Every candidate is named; the newest keep their
   * full details while those fit.
   */
  report(): PendingFindingCandidate[] {
    const exported = this.list().map(withoutCredentialHeaders);
    const report = exported.map(withoutDetails);
    let used = size(report);
    for (let i = exported.length - 1; i >= 0; i--) {
      const extra = size(exported[i]) - size(report[i]);
      if (used + extra > MAX_REPORT_CHARS) continue;
      used += extra;
      report[i] = exported[i];
    }
    return report;
  }

  /**
   * Text appended to the post-compaction prompt; empty when nothing was ever
   * pending. A resumed prompt can still carry the block from an earlier
   * compaction, so each block says it replaces those.
   */
  formatForContinuation(): string {
    if (!this.everRecorded) return "";
    if (this.candidates.size === 0)
      return "Pending candidate findings: none. Every candidate listed as pending earlier in this prompt has since been documented or ruled out.";
    // Newest first, so the budget drops the oldest details.
    const detailed: PendingFindingCandidate[] = [];
    const titlesOnly: string[] = [];
    let used = 0;
    for (const candidate of this.list().reverse()) {
      const size = JSON.stringify(candidate, null, 2).length;
      if (used + size > MAX_CONTINUATION_CHARS) {
        titlesOnly.push(candidate.title);
        continue;
      }
      used += size;
      detailed.push(candidate);
    }
    return [
      "Pending candidate findings: document_vulnerability failed for each of these and none is documented yet. This list replaces any earlier one in this prompt. The details below are exact; reuse them to fix the failure and resubmit, or report the candidate in your final response if it cannot be documented.",
      "```json",
      JSON.stringify(detailed.reverse(), null, 2),
      "```",
      titlesOnly.length > 0 &&
        `Also pending, details omitted for size: ${titlesOnly.reverse().join("; ")}`,
    ]
      .filter(Boolean)
      .join("\n");
  }
}
