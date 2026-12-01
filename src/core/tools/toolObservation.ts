export function isToolObservation(toolName: string, output: unknown): boolean {
  if (output === null || typeof output !== "object")
    return (
      toolName !== "http_request" &&
      toolName !== "spawn_pentest_agent" &&
      typeof output === "string" &&
      output.length > 0
    );
  if (
    ("isError" in output && output.isError === true) ||
    ("type" in output &&
      (output.type === "error-text" || output.type === "error-json"))
  )
    return false;
  if (toolName === "http_request") {
    if (
      !("status" in output) ||
      typeof output.status !== "number" ||
      output.status < 100 ||
      output.status > 599
    )
      return false;
    return !(
      "capture" in output &&
      output.capture !== null &&
      typeof output.capture === "object" &&
      "complete" in output.capture &&
      output.capture.complete === false
    );
  }
  return !("success" in output && output.success === false);
}
