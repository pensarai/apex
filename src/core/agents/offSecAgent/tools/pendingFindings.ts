/**
 * Findings a run tried to document and could not. A failed
 * `document_vulnerability` call leaves its details only in conversation
 * history, which context compaction summarizes away; this buffer keeps the
 * reproducing request so the agent can resubmit it afterwards, and so a
 * candidate that never gets documented is still reported when the run ends.
 */

import { redactSecretValues } from "./executeCommand";
import type { HttpPocRequest } from "./httpPoc";

const MAX_CANDIDATES = 20;
const MAX_REASON_CHARS = 2_000;
const MAX_EVIDENCE_CHARS = 2_000;
const MAX_POC_CHARS = 8_000;
const MAX_BODY_CHARS = 4_000;
const MAX_HEADER_CHARS = 1_000;

export interface PendingFindingCandidate {
  title: string;
  endpoint: string;
  vulnerabilityClass?: string;
  evidence: string;
  pocType: "bash" | "python" | "javascript" | "http";
  /** The reproducing requests of an HTTP PoC. */
  pocRequests?: HttpPocRequest[];
  /** The reproducing script of a script PoC. */
  pocContent?: string;
  /** Why the last `document_vulnerability` attempt failed. */
  failureReason: string;
}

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

  /** Records a failed attempt, replacing any earlier one with the same title. */
  record(candidate: PendingFindingCandidate, secretValues?: string[]): void {
    const bounded: PendingFindingCandidate = {
      ...candidate,
      title: key(candidate.title),
      evidence: cap(candidate.evidence, MAX_EVIDENCE_CHARS),
      failureReason: cap(candidate.failureReason, MAX_REASON_CHARS),
      ...(candidate.pocRequests && {
        pocRequests: candidate.pocRequests.map(capRequest),
      }),
      ...(candidate.pocContent !== undefined && {
        pocContent: cap(candidate.pocContent, MAX_POC_CHARS),
      }),
    };
    const redacted = JSON.parse(
      redactSecretValues(JSON.stringify(bounded), secretValues),
    ) as PendingFindingCandidate;
    // Re-insert so the most recent attempt is last and the oldest is evicted first.
    this.candidates.delete(redacted.title);
    this.candidates.set(redacted.title, redacted);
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

  /** Text appended to the post-compaction prompt; empty when nothing is pending. */
  formatForContinuation(): string {
    if (this.candidates.size === 0) return "";
    return [
      "Pending candidate findings: document_vulnerability failed for each of these and none is documented yet. The details below are exact; reuse them to fix the failure and resubmit, or report the candidate in your final response if it cannot be documented.",
      "```json",
      JSON.stringify(this.list(), null, 2),
      "```",
    ].join("\n");
  }
}
