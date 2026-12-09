import { createContext, type ReactNode, useContext } from "react";
import { unchanged } from "../components/shared/connector-call";
import { type ConnectorCalls, createConnectorCalls } from "../connector-calls";

const ConnectorCallsContext = createContext<ConnectorCalls>(
  createConnectorCalls(unchanged),
);

/** The open session's connector call snapshots, which every surface renders. */
export function ConnectorCallsProvider({
  value,
  children,
}: {
  value: ConnectorCalls;
  children: ReactNode;
}) {
  return (
    <ConnectorCallsContext.Provider value={value}>
      {children}
    </ConnectorCallsContext.Provider>
  );
}

export function useConnectorCalls(): ConnectorCalls {
  return useContext(ConnectorCallsContext);
}
