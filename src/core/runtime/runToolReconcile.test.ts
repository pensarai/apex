import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  reconcileToolOperation,
  TOOL_READ_RETRY_BUDGET,
  toolInputDigest,
} from "./runToolReconcile";
import type { RecordedToolOperation } from "./runToolStore";

type Row = {
  state: RecordedToolOperation["state"];
  policy: RecordedToolOperation["policy"];
  receipt: "none" | "matching" | "other_operation" | "other_input";
  readRepeats: "under_budget" | "at_budget";
  decision: string;
};

const table: { readRetryBudget: number; rows: Row[] } = JSON.parse(
  readFileSync(
    join(import.meta.dirname, "fixtures/toolReconciliation.json"),
    "utf8",
  ),
);

function operation(row: Row): RecordedToolOperation {
  return {
    schemaVersion: 1,
    operationId: "top_00000000-0000-4000-8000-000000000001",
    executionAttemptId: "exec_00000000-0000-4000-8000-000000000001",
    toolCallId: "tc_1",
    toolName: "synthetic_tool",
    input: { path: "/orders", body: { qty: 1 } },
    policy: row.policy,
    sequence: 1,
    context: { epoch: 1, revision: 2 },
    state: row.state,
    ...(row.state === "settled" && {
      output: { type: "json", value: { journaled: true } },
    }),
    startedAt: "2026-10-05T00:00:00.000Z",
    updatedAt: "2026-10-05T00:00:00.000Z",
  } as RecordedToolOperation;
}

function receiptFor(row: Row, op: RecordedToolOperation) {
  if (row.receipt === "none") return null;
  return {
    operationId:
      row.receipt === "other_operation"
        ? "top_00000000-0000-4000-8000-000000000002"
        : op.operationId,
    toolCallId: op.toolCallId,
    inputDigest: toolInputDigest(
      op.toolName,
      row.receipt === "other_input" ? { path: "/orders" } : op.input,
    ),
    output: { type: "json" as const, value: { receipt: true } },
  };
}

describe("tool reconciliation table", () => {
  it("covers every state, policy, receipt and budget combination", () => {
    expect(table.readRetryBudget).toBe(TOOL_READ_RETRY_BUDGET);
    expect(table.rows).toHaveLength(3 * 4 * 4 * 2);
  });

  it.each(
    table.rows,
  )("$state $policy receipt=$receipt $readRepeats → $decision", (row) => {
    const op = operation(row);
    const outcome = reconcileToolOperation(op, {
      receipt: receiptFor(row, op),
      priorRepeats:
        row.readRepeats === "at_budget" ? TOOL_READ_RETRY_BUDGET : 0,
    });
    expect(outcome.decision).toBe(row.decision);
    if (outcome.decision === "committed") {
      expect(outcome.output).toEqual({
        type: "json",
        value: { receipt: true },
      });
    }
    if (outcome.decision === "pause") {
      expect(outcome.reason).toContain("tool operation tc_1 (synthetic_tool)");
    }
  });

  it("digests inputs independently of key order", () => {
    expect(toolInputDigest("t", { a: 1, b: { c: 2, d: 3 } })).toBe(
      toolInputDigest("t", { b: { d: 3, c: 2 }, a: 1 }),
    );
  });
});
