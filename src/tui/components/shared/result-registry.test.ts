import { describe, expect, it, vi } from "vitest";

// The real @opentui/core entrypoint loads tree-sitter .scm grammars, which
// node-environment vitest cannot parse; only StyledText is used at runtime
// on the paths under test.
vi.mock("@opentui/core", () => ({
  StyledText: class StyledText {},
}));
vi.mock("./syntax-highlight", () => ({
  highlightCode: () => null,
}));

import { getResultSummary } from "./result-registry";

describe("document_vulnerability result summary", () => {
  it("shows the candidate warning without treating the saved report as failed", () => {
    expect(
      getResultSummary(
        {
          success: true,
          finding: { title: "Example finding", severity: "HIGH" },
          candidateUpdateWarning:
            "The report was saved, but the candidate record could not be updated.",
        },
        "document_vulnerability",
      ),
    ).toEqual({
      text: "[HIGH] Example finding — The report was saved, but the candidate record could not be updated.",
      isError: false,
    });
  });
});

describe("background start result summary", () => {
  it("shows the first sentence of a started background agent's message, not an HTTP status", () => {
    expect(
      getResultSummary(
        {
          success: true,
          status: "running",
          totalTasks: 2,
          failedTasks: 0,
          results: [],
          message:
            "2/2 recon workers running in the background. Each completion will be delivered to you as a message.",
        },
        "spawn_recon_agent",
      ),
    ).toEqual({
      text: "2/2 recon workers running in the background.",
      isError: false,
    });
  });

  it("shows a word status without a message as it is", () => {
    expect(
      getResultSummary(
        { success: true, status: "stopped", sessionId: "ses_child" },
        "stop_agent",
      ),
    ).toEqual({ text: "Status: stopped", isError: false });
  });

  it("still reads a numeric status as an HTTP response", () => {
    expect(getResultSummary({ status: 404 }, "http_request")).toMatchObject({
      text: "Status: 404",
      isError: true,
    });
  });
});

describe("list_files result summary", () => {
  it("shows an exact count for untruncated listings", () => {
    const summary = getResultSummary(
      {
        success: true,
        error: "",
        files: ["a.txt", "b.txt", "c.txt"],
        directory: "/x",
        count: 3,
      },
      "list_files",
    );
    expect(summary?.text).toBe("3 files");
    expect(summary?.isError).toBe(false);
  });

  it("shows the exact total it paid for when a flat listing is truncated", () => {
    const summary = getResultSummary(
      {
        success: true,
        error: "Showing 500 of 600 entries",
        files: Array.from({ length: 20 }, (_, i) => `f${i}`),
        directory: "/x",
        count: 500,
        totalFound: 600,
        truncated: true,
      },
      "list_files",
    );
    expect(summary?.text).toBe("600 files");
    expect(summary?.fullText).toContain("(600 total)");
  });

  it("labels a recursive truncation's lower-bound count honestly", () => {
    const summary = getResultSummary(
      {
        success: true,
        error:
          "Listing truncated at 200 entries — narrow the directory or use grep",
        files: Array.from({ length: 20 }, (_, i) => `f${i}`),
        directory: "/x",
        count: 200,
        totalFound: 201,
        totalFoundLowerBound: true,
        truncated: true,
      },
      "list_files",
    );
    expect(summary?.text).toBe("at least 201 files");
    expect(summary?.fullText).toContain("(at least 201 total)");
  });

  it("never poses a bare truncation flag as an exact count", () => {
    const summary = getResultSummary(
      {
        success: true,
        error: "",
        files: Array.from({ length: 20 }, (_, i) => `f${i}`),
        directory: "/x",
        count: 200,
        truncated: true,
      },
      "list_files",
    );
    expect(summary?.text).toBe("200+ files");
  });

  it("keeps the failure path", () => {
    const summary = getResultSummary(
      { success: false, error: "EACCES: permission denied", files: [] },
      "list_files",
    );
    expect(summary?.isError).toBe(true);
    expect(summary?.text).toContain("EACCES");
  });
});

describe("whole-list plan summaries", () => {
  const plan = {
    version: 1,
    revision: 2,
    plan: [
      { step: "Inspect", status: "completed" },
      { step: "Verify", status: "in_progress" },
    ],
  };
  it("shows the same accepted snapshot for writes and reads", () => {
    const expected = {
      text: "1/2 complete · Verify",
      isError: false,
      fullText: "[completed] Inspect\n[in_progress] Verify",
    };
    expect(getResultSummary(plan, "update_plan")).toEqual(expected);
    expect(getResultSummary(plan, "list_tasks")).toEqual(expected);
  });
  it("shows clear and failed writes without fabricated progress", () => {
    expect(
      getResultSummary({ version: 1, revision: 3, plan: [] }, "update_plan")
        ?.text,
    ).toBe("Plan cleared");
    expect(getResultSummary({ success: false }, "update_plan")?.isError).toBe(
      true,
    );
  });
});
