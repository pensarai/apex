/**
 * One tool an external system offers this run. Plain data, so a host builds it
 * without sharing Apex's copy of the `ai` package.
 */
export interface ConnectorToolSpec {
  /**
   * Connector key, such as `tickets` or `mcp:docs`: letters, digits and `-` in
   * segments joined by `:`. Never contains `_`, which keeps exposed names unique.
   */
  connector: string;
  /** The connection the tool reaches; passed back to `invoke` and recorded on every result. */
  connectionId: string;
  /** Tool name within the connector, passed back to `invoke` unchanged; the model sees a safe alias (see `connectorToolName`). */
  name: string;
  description: string;
  /** JSON Schema of the tool input; must describe an object. */
  inputSchema: Record<string, unknown>;
  /** A tool that can change the external system is withheld from plan mode and from runs without an approval gate. */
  readOnly: boolean;
  /** Positive integer cap on the serialized output, in bytes; lowered to the adapter's ceiling when higher. Any other value drops the tool. */
  maxOutputBytes?: number;
}

export interface ConnectorToolCall {
  connectionId: string;
  /** The spec's `name`, not the exposed tool name. */
  tool: string;
  input: unknown;
  toolCallId: string;
  abortSignal?: AbortSignal;
}

export interface ConnectorToolResult {
  /** Any JSON-serializable value. */
  output: unknown;
  /** The external system reported a failure the model can act on. */
  isError?: boolean;
}

/**
 * Supplies tools from external systems. The host that creates a provider
 * closes it; Apex closes only the providers it derives through `select`.
 */
export interface ConnectorToolProvider {
  /**
   * Called once per agent; returns at most `MAX_CONNECTOR_TOOLS` specs in a
   * deterministic order. A rejection leaves the agent without connector tools.
   */
  list(): Promise<readonly ConnectorToolSpec[]>;
  invoke(call: ConnectorToolCall): Promise<ConnectorToolResult>;
  /**
   * Credentials the host configured for these tools, such as API tokens. Added
   * to the run's secret values, so connector results and shell output are
   * scrubbed of them.
   */
  secretValues?: readonly string[];
  /** Narrows to the given exposed tool names for a child agent. */
  select?(names: readonly string[]): ConnectorToolProvider;
  close?(): Promise<void>;
}

/** Which of its parent's connector tools a child agent gets. Can only narrow. */
export type ConnectorToolSelection =
  | "inherit"
  | "none"
  | { tools: readonly string[] };
