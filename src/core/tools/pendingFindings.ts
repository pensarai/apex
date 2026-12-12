/**
 * Findings a run tried to document and could not. A failed
 * `document_vulnerability` call leaves its details only in conversation
 * history, which context compaction summarizes away; this buffer keeps the
 * reproducing request so the agent can resubmit it afterwards, and so a
 * candidate that never gets documented is still reported when the run ends.
 */

import { z } from "zod";
import { redactSecretValues } from "./executeCommand";
import { type HttpPocRequest, httpPocRequestSchema } from "./httpPoc";

const MAX_CANDIDATES = 20;
const MAX_REASON_CHARS = 2_000;
const MAX_EVIDENCE_CHARS = 2_000;
const MAX_POC_CHARS = 8_000;
const MAX_BODY_CHARS = 4_000;
const MAX_HEADER_CHARS = 1_000;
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

function cap(text: string, max: number): string {
  return text.length <= max
    ? text
    : `${text.slice(0, max)}…[truncated ${text.length - max} chars]`;
}

function capRequest(request: HttpPocRequest): HttpPocRequest {
  return {
    ...request,
    ...(request.headers && {
      headers: Object.fromEntries(
        Object.entries(request.headers).map(([name, value]) => [
          name,
          cap(value, MAX_HEADER_CHARS),
        ]),
      ),
    }),
    ...(request.body !== undefined && {
      body: cap(request.body, MAX_BODY_CHARS),
    }),
  };
}

function key(title: string): string {
  return title.trim();
}

export class PendingFindings {
  private readonly candidates = new Map<string, PendingFindingCandidate>();
  private everRecorded = false;

  /** Records a failed attempt, replacing any earlier one with the same title. */
  record(candidate: PendingFindingCandidate, secretValues?: string[]): void {
    // Redact before truncating: a cut through a secret would leave a fragment
    // that no longer matches.
    const redacted = JSON.parse(
      redactSecretValues(JSON.stringify(candidate), secretValues),
    ) as PendingFindingCandidate;
    const bounded: PendingFindingCandidate = {
      ...redacted,
      title: key(redacted.title),
      evidence: cap(redacted.evidence, MAX_EVIDENCE_CHARS),
      failureReason: cap(redacted.failureReason, MAX_REASON_CHARS),
      ...(redacted.pocRequests && {
        pocRequests: redacted.pocRequests.map(capRequest),
      }),
      ...(redacted.pocContent !== undefined && {
        pocContent: cap(redacted.pocContent, MAX_POC_CHARS),
      }),
    };
    this.everRecorded = true;
    // Re-insert so the most recent attempt is last and the oldest is evicted first.
    this.candidates.delete(bounded.title);
    this.candidates.set(bounded.title, bounded);
    while (this.candidates.size > MAX_CANDIDATES) {
      const oldest = this.candidates.keys().next().value;
      if (oldest === undefined) break;
      this.candidates.delete(oldest);
    }
  }

  /** Drops a candidate once it is documented or ruled out. */
  resolve(title: string): void {
    this.candidates.delete(key(title));
  }

  list(): PendingFindingCandidate[] {
    return [...this.candidates.values()];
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
