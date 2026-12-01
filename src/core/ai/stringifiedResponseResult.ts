import { asSchema, type FlexibleSchema } from "ai";

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

/**
 * Models sometimes send the `response` tool's `result` as a JSON string instead
 * of the object it holds. Returns the call's input with `result` decoded, when
 * that decoded input passes the tool's schema; otherwise `undefined`.
 */
export async function unwrapStringifiedResponseResult(
  input: string,
  inputSchema: FlexibleSchema<unknown>,
): Promise<string | undefined> {
  const args = parseJson(input);
  if (typeof args !== "object" || args === null) return undefined;
  const { result } = args as { result?: unknown };
  if (typeof result !== "string") return undefined;
  const decoded = parseJson(result);
  if (typeof decoded !== "object" || decoded === null) return undefined;
  const candidate = { ...args, result: decoded };
  const validation = await asSchema(inputSchema).validate?.(candidate);
  return validation?.success ? JSON.stringify(validation.value) : undefined;
}
