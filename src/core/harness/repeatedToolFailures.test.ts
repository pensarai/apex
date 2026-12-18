import type { StepResult, ToolSet } from "ai";
import { describe, expect, it, vi } from "vitest";
import {
  RepeatedToolFailureError,
  repeatedToolFailures,
  trailingToolFailure,
} from "./repeatedToolFailures";

type Part = StepResult<ToolSet>["content"][number];

const result = (toolName: string, output: unknown, input: unknown = {}): Part =>
  ({
    type: "tool-result",
    toolCallId: "c",
    toolName,
    input,
    output,
  }) as Part;
const failed = (
  error: string,
  toolName = "http_request",
  input: unknown = {},
) => result(toolName, { success: false, error }, input);
const thrown = (error: unknown, toolName = "http_request"): Part =>
  ({ type: "tool-error", toolCallId: "c", toolName, input: {}, error }) as Part;
const step = (...content: Part[]) =>
  ({ content }) as unknown as StepResult<ToolSet>;

const PI_ERROR = "Unknown prompt injection id: pi.missing";

describe("trailingToolFailure", () => {
  it("counts identical failures across parallel calls and steps", () => {
    expect(
      trailingToolFailure([
        step(failed(PI_ERROR), failed(PI_ERROR)),
        step({ type: "text", text: "retrying" } as Part, failed(PI_ERROR)),
      ]),
    ).toEqual({ toolName: "http_request", error: PI_ERROR, count: 3 });
  });

  it("counts thrown tool errors by message", () => {
    expect(
      trailingToolFailure([
        step(thrown(new Error("Invalid input"))),
        step(thrown(new Error("Invalid input"))),
      ]),
    ).toEqual({ toolName: "http_request", error: "Invalid input", count: 2 });
  });

  it("resets on a success, a different error or a different tool", () => {
    expect(
      trailingToolFailure([
        step(failed(PI_ERROR), result("http_request", { success: true })),
      ]),
    ).toBeUndefined();
    expect(
      trailingToolFailure([step(failed("Scope violation"), failed(PI_ERROR))])
        ?.count,
    ).toBe(1);
    expect(
      trailingToolFailure([
        step(failed(PI_ERROR, "execute_command"), failed(PI_ERROR)),
      ])?.count,
    ).toBe(1);
  });

  it("does not count calls with different arguments that fail the same way", () => {
    const fetchFailed = "fetch failed: ECONNREFUSED";
    const urls = ["https://a.test/1", "https://a.test/2", "https://a.test/3"];
    const steps = [
      step(
        ...urls.map((url) =>
          failed(fetchFailed, "http_request", { url, method: "GET" }),
        ),
      ),
    ];
    expect(trailingToolFailure(steps)?.count).toBe(1);
    expect(repeatedToolFailures(2, vi.fn())({ steps })).toBe(false);
  });

  it("counts the same arguments as one call whatever their key order or description", () => {
    const body = { kind: "prompt_injection_ref", id: "pi.missing" };
    expect(
      trailingToolFailure([
        step(
          failed(PI_ERROR, "http_request", {
            url: "https://a.test/chat",
            body,
            toolCallDescription: "Send the payload",
          }),
        ),
        step(
          failed(PI_ERROR, "http_request", {
            toolCallDescription: "Retry the payload",
            body: { id: "pi.missing", kind: "prompt_injection_ref" },
            url: "https://a.test/chat",
          }),
        ),
      ]),
    ).toEqual({ toolName: "http_request", error: PI_ERROR, count: 2 });
  });

  it("does not treat a response the target rejected as a failed call", () => {
    expect(
      trailingToolFailure([
        step(
          result("http_request", { success: false, status: 401 }),
          result("http_request", { success: false, status: 401, error: "" }),
        ),
      ]),
    ).toBeUndefined();
  });
});

describe("repeatedToolFailures", () => {
  it("stops at the limit and reports the failure", async () => {
    const onStop = vi.fn();
    const stop = repeatedToolFailures(3, onStop);
    expect(
      await stop({ steps: [step(failed(PI_ERROR), failed(PI_ERROR))] }),
    ).toBe(false);
    expect(onStop).not.toHaveBeenCalled();
    expect(
      await stop({
        steps: [
          step(failed(PI_ERROR), failed(PI_ERROR)),
          step(failed(PI_ERROR)),
        ],
      }),
    ).toBe(true);
    expect(onStop).toHaveBeenCalledWith({
      toolName: "http_request",
      error: PI_ERROR,
      count: 3,
    });
  });

  it("names the tool and error when the run fails", () => {
    expect(
      new RepeatedToolFailureError({
        toolName: "http_request",
        error: PI_ERROR,
        count: 10,
      }).message,
    ).toBe(
      `Stopped after 10 consecutive http_request calls failed with: ${PI_ERROR}`,
    );
  });
});
