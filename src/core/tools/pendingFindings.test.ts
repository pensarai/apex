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

  it("redacts a secret that JSON would escape, and never rewrites a key", () => {
    const pending = new PendingFindings();
    const secret = 'Pa55"word\\x';
    pending.record(
      candidate({
        pocType: "bash",
        pocRequests: undefined,
        pocContent: `curl -u admin:${secret} https://example.com/orders/42`,
        evidence: "the evidence field",
      }),
      [secret, "evidence"],
    );
    const [stored] = pending.list();
    expect(stored.pocContent).toBe(
      "curl -u admin:[REDACTED] https://example.com/orders/42",
    );
    expect(stored.evidence).toBe("the [REDACTED] field");
  });

  it("bounds a candidate with many large requests and still keeps its requests", () => {
    const pending = new PendingFindings();
    pending.record(
      candidate({
        pocRequests: Array.from({ length: 40 }, (_, i) => ({
          method: "POST",
          url: `https://example.com/orders/${i}?q=${"a".repeat(5_000)}`,
          headers: { "X-Trace": "h".repeat(5_000) },
          body: "b".repeat(50_000),
          expectBodyContains: "e".repeat(5_000),
        })),
      }),
    );
    const [stored] = pending.list();
    expect(JSON.stringify(stored).length).toBeLessThanOrEqual(24_000);
    expect(stored.pocRequests?.length).toBeGreaterThan(0);
    expect(stored.pocRequests?.length).toBeLessThanOrEqual(10);
    expect(stored.pocRequests?.[0].url).toContain(
      "https://example.com/orders/0?q=aaa",
    );
    // Within the continuation budget, so the details are not dropped to a title.
    expect(pending.formatForContinuation()).toContain(
      "https://example.com/orders/0?q=aaa",
    );
  });

  it("keeps the same title on two targets apart", () => {
    const pending = new PendingFindings();
    pending.record(candidate({ targetId: "orders-api" }));
    pending.record(candidate({ targetId: "billing-api" }));
    expect(pending.list().map((c) => c.targetId)).toEqual([
      "orders-api",
      "billing-api",
    ]);
    pending.markDocumented(candidate().title, "orders-api");
    expect(pending.list().map((c) => c.targetId)).toEqual(["billing-api"]);
    // A failed re-submission of the documented one does not come back.
    pending.record(candidate({ targetId: "orders-api" }));
    expect(pending.list().map((c) => c.targetId)).toEqual(["billing-api"]);
  });

  it("keeps credential headers for replay and strips them from the report", () => {
    const pending = new PendingFindings();
    pending.record(
      candidate({
        pocRequests: [
          {
            method: "GET",
            url: "https://example.com/orders/42",
            headers: {
              Authorization: "Bearer abc.def.ghi",
              Cookie: "session=s3cr3t",
              "X-Api-Key": "k-123",
              Accept: "application/json",
            },
          },
        ],
      }),
    );
    expect(pending.list()[0].pocRequests?.[0].headers?.Authorization).toBe(
      "Bearer abc.def.ghi",
    );
    expect(pending.formatForContinuation()).toContain("Bearer abc.def.ghi");
    expect(pending.report()[0].pocRequests?.[0].headers).toEqual({
      Authorization: "[REDACTED]",
      Cookie: "[REDACTED]",
      "X-Api-Key": "[REDACTED]",
      Accept: "application/json",
    });
  });

  it("keeps the report within budget, summarizing the oldest candidates", () => {
    const pending = new PendingFindings();
    for (let i = 0; i < 20; i++) {
      pending.record(
        candidate({
          title: `Candidate ${i}`,
          endpoint: `https://example.com/${"p".repeat(1_900)}`,
          targetId: "t".repeat(300),
          vulnerabilityClass: "v".repeat(300),
          evidence: "e".repeat(2_000),
          failureReason: "f".repeat(2_000),
          pocType: "bash",
          pocRequests: undefined,
          pocContent: "x".repeat(8_000),
        }),
      );
    }
    const report = pending.report();
    expect(report).toHaveLength(20);
    expect(JSON.stringify(report).length).toBeLessThanOrEqual(60_000);
    expect(report[0]).not.toHaveProperty("pocContent");
    expect(report[0].title).toBe("Candidate 0");
    expect(report[19].pocContent).toContain("xxx");
  });
});
