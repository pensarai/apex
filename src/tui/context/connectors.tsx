import { createContext, type ReactNode, useContext } from "react";
import {
  createSessionMcpServers,
  type SessionMcpServers,
} from "../session-mcp";

const SessionMcpServersContext = createContext<SessionMcpServers>(
  createSessionMcpServers(undefined, { disabled: false }),
);

/** The TUI's MCP servers; each operator session opens its own provider from them. */
export function SessionMcpServersProvider({
  value,
  children,
}: {
  value: SessionMcpServers;
  children: ReactNode;
}) {
  return (
    <SessionMcpServersContext.Provider value={value}>
      {children}
    </SessionMcpServersContext.Provider>
  );
}

export function useSessionMcpServers(): SessionMcpServers {
  return useContext(SessionMcpServersContext);
}
