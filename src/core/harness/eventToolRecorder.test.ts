import { describe, expect, it } from "vitest";
import { createEventToolRecorder } from "./eventToolRecorder";
import { AgentMessageWriter } from "./messagePersistence";
import type { RecordedEvent } from "./recordedEvents";

const call = { toolCallId: "call", toolName: "probe", input: {} };
const intent: RecordedEvent = {
  event: "tool-call-complete",
  payload: { ...call, args: call.input, sessionId: "session" },
};
const observation = (result: unknown): RecordedEvent => ({
  event: "tool-result",
  payload: { ...call, result, sessionId: "session" },
});
const replay = (events: RecordedEvent[]) =>
  createEventToolRecorder(
    new AgentMessageWriter({ messagesPath: null }),
    "session",
    events,
  );

describe("local canonical tool receipts", () => {
  it.each([
    { success: true },
    { type: "error-text", value: "Tool call failed" },
    { type: "error-json", value: { reason: "Rejected" } },
    "observed result",
  ])("does not settle an unknown operation from an observation: %j", async (result) => {
    const recorder = replay([intent, observation(result)]);
    await expect(recorder.beforeExecute(call)).rejects.toThrow("unknown");
  });

  it("reuses the canonical receipt despite later observations", async () => {
    const receipt: RecordedEvent = {
      ...observation("display"),
      modelOutput: { type: "error-text", value: "Canonical rejection" },
    };
    const recorder = replay([intent, receipt, observation({ success: true })]);
    await expect(recorder.beforeExecute(call)).resolves.toEqual({
      kind: "reuse",
      output: receipt.modelOutput,
    });
  });

  it("preserves ordinary JSON that resembles an SDK error", async () => {
    const value = { type: "error-text", value: "ordinary tool data" };
    const receipt: RecordedEvent = {
      ...observation(value),
      modelOutput: { type: "json", value },
    };
    await expect(
      replay([intent, receipt]).beforeExecute(call),
    ).resolves.toEqual({
      kind: "reuse",
      output: { type: "json", value },
    });
  });
});
