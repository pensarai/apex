import { describe, expect, it } from "vitest";
import {
  type PendingFindingCandidate,
  PendingFindings,
} from "./pendingFindings";

function candidate(
  overrides: Partial<PendingFindingCandidate> = {},
): PendingFindingCandidate {
  return {
    title: "IDOR on GET /orders/{id}",
    endpoint: "https://example.com/orders/42",
    evidence: "Order 42 belongs to another tenant and was returned.",
    pocType: "http",
    pocRequests: [
      {
        method: "GET",
        url: "https://example.com/orders/42?expand=owner",
        headers: { Authorization: "Bearer $USER_B_TOKEN" },
        expectStatus: 200,
      },
    ],
    failureReason: "POC exited with code 1.",
    ...overrides,
  };
}

describe("PendingFindings", () => {
  it("has no continuation text when nothing is pending", () => {
    expect(new PendingFindings().formatForContinuation()).toBe("");
  });

  it("keeps the exact reproducing request and failure reason", () => {
    const pending = new PendingFindings();
    pending.record(candidate());
    const text = pending.formatForContinuation();
    expect(text).toContain("IDOR on GET /orders/{id}");
    expect(text).toContain('"method": "GET"');
    expect(text).toContain("https://example.com/orders/42?expand=owner");
    expect(text).toContain("Bearer $USER_B_TOKEN");
    expect(text).toContain("POC exited with code 1.");
  });

  it("keeps one entry per title, holding the latest attempt", () => {
    const pending = new PendingFindings();
    pending.record(candidate());
    pending.record(
      candidate({
        title: " IDOR on GET /orders/{id} ",
        failureReason: "later",
      }),
    );
    expect(pending.list()).toHaveLength(1);
    expect(pending.list()[0].failureReason).toBe("later");
  });

  it("drops a candidate once it is resolved", () => {
    const pending = new PendingFindings();
    pending.record(candidate());
    pending.resolve(" IDOR on GET /orders/{id} ");
    expect(pending.list()).toEqual([]);
  });

  it("redacts secret values", () => {
    const pending = new PendingFindings();
    pending.record(
      candidate({
        pocType: "bash",
        pocContent: "curl -H 'X-Key: hunter2-secret'",
      }),
      ["hunter2-secret"],
    );
    expect(JSON.stringify(pending.list())).not.toContain("hunter2-secret");
  });

  it("bounds each candidate and evicts the oldest past the cap", () => {
    const pending = new PendingFindings();
    for (let i = 0; i < 25; i++) {
      pending.record(
        candidate({
          title: `Finding ${i}`,
          pocType: "bash",
          pocRequests: undefined,
          pocContent: "x".repeat(100_000),
          evidence: "e".repeat(100_000),
          failureReason: "f".repeat(100_000),
        }),
      );
    }
    const titles = pending.list().map((c) => c.title);
    expect(titles).toHaveLength(20);
    expect(titles[0]).toBe("Finding 5");
    expect(titles.at(-1)).toBe("Finding 24");
    expect(pending.formatForContinuation().length).toBeLessThan(300_000);
  });

  it("redacts a secret that the size cap would otherwise cut in half", () => {
    const pending = new PendingFindings();
    const secret = "hunter2-secret-value";
    pending.record(
      candidate({ failureReason: `${"f".repeat(1_990)}${secret}` }),
      [secret],
    );
    expect(pending.list()[0].failureReason).toContain("[REDACTED]");
    expect(JSON.stringify(pending.list())).not.toContain("hunter2");
  });

  it("keeps the continuation text within budget, dropping the oldest details first", () => {
    const pending = new PendingFindings();
    for (let i = 0; i < 20; i++) {
      pending.record(
        candidate({
          title: `Finding ${i}`,
          pocRequests: Array.from({ length: 10 }, () => ({
            method: "POST",
            url: "https://example.com/orders",
            body: "b".repeat(4_000),
          })),
        }),
      );
    }
    const text = pending.formatForContinuation();
    expect(text.length).toBeLessThan(65_000);
    expect(text).toContain('"title": "Finding 19"');
    expect(text).not.toContain('"title": "Finding 0"');
    expect(text).toMatch(/details omitted for size: Finding 0; /);
  });

  it("tells a resumed prompt that earlier pending lists are settled", () => {
    const pending = new PendingFindings();
    pending.record(candidate());
    expect(pending.formatForContinuation()).toContain(
      "replaces any earlier one",
    );
    pending.resolve(candidate().title);
    expect(pending.formatForContinuation()).toMatch(
      /^Pending candidate findings: none\./,
    );
  });
});
