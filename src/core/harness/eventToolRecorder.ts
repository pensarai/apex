import type { ToolResultPart } from "ai";
import type { ToolExecutionRecorder } from "../runtime/runToolStore";
import type { AgentMessageWriter } from "./messagePersistence";
import type { RecordedEvent } from "./recordedEvents";

export function createEventToolRecorder(
  writer: AgentMessageWriter,
  sessionId: string,
  recorded: readonly RecordedEvent[] = [],
): ToolExecutionRecorder {
  const calls = new Map<
    string,
    { toolName: string; input: unknown; output?: ToolResultPart["output"] }
  >();
  for (const record of recorded) {
    const event = record.payload;
    if ((event.sessionId ?? event.subagentId ?? sessionId) !== sessionId)
      continue;
    if (record.event === "tool-call-complete") {
      const call = record.payload;
      if (!calls.has(call.toolCallId))
        calls.set(call.toolCallId, {
          toolName: call.toolName,
          input: call.args,
        });
    } else if (record.event === "tool-result") {
      const result = record.payload;
      const call = calls.get(result.toolCallId);
      if (call && (record.modelOutput || call.output === undefined))
        call.output =
          record.modelOutput ??
          (typeof result.result === "string"
            ? { type: "text", value: result.result }
            : {
                type: "json",
                value: result.result as Extract<
                  ToolResultPart["output"],
                  { type: "json" }
                >["value"],
              });
    }
  }
  let failed: unknown;
  const commit = async (record: RecordedEvent) => {
    if (failed) throw failed;
    try {
      await writer.commitEvent(record);
    } catch (error) {
      failed = error;
      throw error;
    }
  };
  return {
    async beforeExecute(input) {
      if (failed) throw failed;
      const existing = calls.get(input.toolCallId);
      if (existing) {
        if (
          existing.toolName !== input.toolName ||
          JSON.stringify(existing.input) !== JSON.stringify(input.input)
        )
          throw new Error("Conflicting recorded tool call");
        if (!existing.output)
          throw new Error(
            "Recorded tool outcome is unknown; refusing re-execution",
          );
        return { kind: "reuse", output: structuredClone(existing.output) };
      }
      calls.set(input.toolCallId, {
        toolName: input.toolName,
        input: structuredClone(input.input),
      });
      await commit({
        event: "tool-call-complete",
        payload: { ...input, args: input.input, sessionId },
      });
      return { kind: "execute" };
    },
    async settle(toolCallId, output) {
      const call = calls.get(toolCallId);
      if (!call) throw new Error("Cannot settle an unrecorded tool call");
      const result =
        output.type === "json" || output.type === "text"
          ? output.value
          : output;
      await commit({
        event: "tool-result",
        modelOutput: structuredClone(output),
        payload: { toolCallId, toolName: call.toolName, result, sessionId },
      });
      call.output = structuredClone(output);
    },
    async unknown() {},
    async flush() {
      await writer.waitForPendingWrites();
      if (failed) throw failed;
      if (writer.eventsLost)
        throw new Error("The recorded event log is incomplete");
    },
  };
}
