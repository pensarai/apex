import { createHash } from "node:crypto";

const MAX_TOOL_NAME_LENGTH = 64;
const HASH_LENGTH = 8;
const CONNECTOR_KEY = /^[A-Za-z0-9-]+(?::[A-Za-z0-9-]+)*$/;
const TOOL_NAME = /^[A-Za-z0-9_-]+$/;

/**
 * The model-facing name of a connector tool: `<connector>__<tool>`, with the
 * key's `:` mapped to `_`. Keys hold no `_`, so distinct pairs map to distinct
 * names. A name over the model's 64-character limit keeps its first 55
 * characters and ends in a hash of the full name, so two long names don't
 * truncate to the same string. Returns undefined for a key or tool name
 * outside the allowed characters.
 */
export function connectorToolName(
  connector: string,
  tool: string,
): string | undefined {
  if (!CONNECTOR_KEY.test(connector) || !TOOL_NAME.test(tool)) return;
  const name = `${connector.replaceAll(":", "_")}__${tool}`;
  if (name.length <= MAX_TOOL_NAME_LENGTH) return name;
  const hash = createHash("sha256")
    .update(name)
    .digest("hex")
    .slice(0, HASH_LENGTH);
  return `${name.slice(0, MAX_TOOL_NAME_LENGTH - HASH_LENGTH - 1)}_${hash}`;
}
