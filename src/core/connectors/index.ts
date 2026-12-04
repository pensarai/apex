export {
  buildConnectorTools,
  type ConnectorTools,
  DEFAULT_CONNECTOR_OUTPUT_BYTES,
  type FramedConnectorResult,
  MAX_CONNECTOR_OUTPUT_BYTES,
  UNTRUSTED_RESULT_NOTE,
} from "./adapter";
export { connectorToolName } from "./names";
export { selectConnectorTools } from "./select";
export type {
  ConnectorToolCall,
  ConnectorToolProvider,
  ConnectorToolResult,
  ConnectorToolSelection,
  ConnectorToolSpec,
} from "./types";
