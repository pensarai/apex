import { createHash } from "node:crypto";

const MAX_TOOL_NAME_LENGTH = 64;
const HASH_LENGTH = 8;
const CONNECTOR_TOOL_PREFIX = "cx_";
const CONNECTOR_KEY = /^[A-Za-z0-9-]+(?::[A-Za-z0-9-]+)*$/;
const UNSAFE_TOOL_NAME_CHARS = /[^A-Za-z0-9_-]/g;

/**
 * The model-facing alias of a connector tool: `cx_<connector>__<tool>`, with
 * the key's `:` and each tool-name character a model can't take (such as
 * MCP's `.`) mapped to `_`. Keys hold no `_`, so distinct keys never share an
 * alias; tool names that differ only in mapped characters do, and the adapter
 * drops all but the first. An alias over the model's 64-character limit keeps
 * its first 55 characters, prefix included, and ends in a hash of the full
 * alias. Returns undefined for an invalid key or an empty tool name.
 */
export function connectorToolName(
  connector: string,
  tool: string,
): string | undefined {
  if (!CONNECTOR_KEY.test(connector) || tool.length === 0) return;
  const key = connector.replaceAll(":", "_");
  const name = `${CONNECTOR_TOOL_PREFIX}${key}__${tool.replace(UNSAFE_TOOL_NAME_CHARS, "_")}`;
  if (name.length <= MAX_TOOL_NAME_LENGTH) return name;
  const hash = createHash("sha256")
    .update(name)
    .digest("hex")
    .slice(0, HASH_LENGTH);
  return `${name.slice(0, MAX_TOOL_NAME_LENGTH - HASH_LENGTH - 1)}_${hash}`;
}

/** Whether a model-facing tool name is a connector tool's alias. */
export function isConnectorToolName(name: string): boolean {
  return name.startsWith(CONNECTOR_TOOL_PREFIX);
}
