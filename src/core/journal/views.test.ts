import { describe, expect, it } from "vitest";
import {
  buildJournalSummaryView,
  JournalEntrySchema,
  reduceTaskJournal,
} from "./index";

const base = {
  schemaVersion: 1,
  runId: "document",
  scopeRevision: "first",
  source: { kind: "host", id: "editor" },
  timestamp: "2026-12-19T20:00:00Z",
};
const admission = JournalEntrySchema.parse({
  ...base,
  sequence: 1,
  eventId: "admission",
  kind: "scope-admitted",
  objectives: [
    {
      objectiveId: "table",
      title: "Check totals",
      acceptanceCriteriaRef: "style",
      requiredUnitIds: ["sum"],
    },
  ],
});
const request = JournalEntrySchema.parse({
  ...base,
  sequence: 2,
  eventId: "question",
  kind: "review-opened",
  requestId: "review",
  requestRevision: 1,
  affectedObjectiveIds: ["table"],
  reason: "Missing source file",
  question: "Which file?",
  neededDecision: "Select the source",
  decisionOwner: { kind: "operator", id: "owner" },
  evidenceRefs: [{ kind: "attachment", id: "private-file" }],
});

describe("journal summary", () => {
  it("lists each outstanding decision once without embedding replies or attachments", () => {
    const summary = buildJournalSummaryView(
      reduceTaskJournal([admission, request]),
    );
    expect(summary?.decisions).toEqual([
      {
        requestId: "review",
        decisionOwner: { kind: "operator", id: "owner" },
        neededDecision: "Select the source",
        affectedObjectiveIds: ["table"],
      },
    ]);
    expect(summary?.objectives).toMatchObject([
      { objectiveId: "table", displayState: "unstarted" },
    ]);
    expect(JSON.stringify(summary)).not.toContain("private-file");
  });

  it("keeps prior revisions inspectable without showing old questions in the current view", () => {
    const history = reduceTaskJournal([
      admission,
      request,
      { ...admission, scopeRevision: "second", eventId: "next", sequence: 3 },
    ]);
    expect(buildJournalSummaryView(history)?.decisions).toEqual([]);
    expect(buildJournalSummaryView(history, "first")?.decisions).toHaveLength(
      1,
    );
    expect(buildJournalSummaryView(history, "absent")).toBeNull();
    expect(buildJournalSummaryView(reduceTaskJournal([]))).toBeNull();
  });

  it("omits withdrawn questions and leaves the objective unstarted", () => {
    const closed = JournalEntrySchema.parse({
      ...base,
      sequence: 3,
      eventId: "closed",
      kind: "review-closed",
      requestId: "review",
      requestRevision: 2,
      disposition: "withdrawn",
      reason: "Received",
    });
    const summary = buildJournalSummaryView(
      reduceTaskJournal([admission, request, closed]),
    );
    expect(summary?.decisions).toEqual([]);
    expect(summary?.objectives[0]?.displayState).toBe("unstarted");
  });
});
