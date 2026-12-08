import { createContext, type ReactNode, useContext } from "react";
import type { ConnectorToolProvider } from "../../core/connectors";

interface ConnectorTools {
  provider: ConnectorToolProvider | undefined;
  /** The MCP flags the TUI was started with, so a Herdr resume reads the same config. */
  launchArgs: readonly string[];
}

const ConnectorToolsContext = createContext<ConnectorTools>({
  provider: undefined,
  launchArgs: [],
});

/** The TUI's connector tools, such as local MCP servers; the process owns and closes them. */
export function ConnectorToolsProvider({
  value,
  children,
}: {
  value: ConnectorTools;
  children: ReactNode;
}) {
  return (
    <ConnectorToolsContext.Provider value={value}>
      {children}
    </ConnectorToolsContext.Provider>
  );
}

export function useConnectorTools(): ConnectorTools {
  return useContext(ConnectorToolsContext);
}
