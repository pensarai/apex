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
});
