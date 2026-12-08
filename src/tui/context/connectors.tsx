import { createContext, type ReactNode, useContext } from "react";
import type { ConnectorToolProvider } from "../../core/connectors";

const ConnectorToolsContext = createContext<ConnectorToolProvider | undefined>(
  undefined,
);

/** The TUI's connector tools, such as local MCP servers; the process owns and closes them. */
export function ConnectorToolsProvider({
  provider,
  children,
}: {
  provider: ConnectorToolProvider | undefined;
  children: ReactNode;
}) {
  return (
    <ConnectorToolsContext.Provider value={provider}>
      {children}
    </ConnectorToolsContext.Provider>
  );
}

export function useConnectorTools(): ConnectorToolProvider | undefined {
  return useContext(ConnectorToolsContext);
}
