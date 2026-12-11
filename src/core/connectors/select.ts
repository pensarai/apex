import { connectorToolName } from "./names";
import type {
  ConnectorToolProvider,
  ConnectorToolSelection,
  ConnectorToolSpec,
} from "./types";

/**
 * The provider a child agent gets. A subset is enforced here even when the
 * host's `select` returns more, so a selection can only narrow. The returned
 * provider's `close` releases only what `select` created, never the parent.
 */
export function selectConnectorTools(
  parent: ConnectorToolProvider | undefined,
  selection: ConnectorToolSelection | undefined,
): ConnectorToolProvider | undefined {
  if (!parent || selection === undefined || selection === "inherit") {
    return parent;
  }
  if (selection === "none") return undefined;
  return narrow(parent, selection.tools);
}

function narrow(
  parent: ConnectorToolProvider,
  names: readonly string[],
): ConnectorToolProvider {
  const allowed = new Set(names);
  const inner = parent.select?.(names) ?? parent;
  let specs: Promise<ConnectorToolSpec[]> | undefined;
  const list = () => {
    specs ??= inner
      .list()
      .then((all) =>
        all.filter((spec) =>
          allowed.has(connectorToolName(spec.connector, spec.name) ?? ""),
        ),
      );
    return specs;
  };
  return {
    list,
    ...(parent.secretValues ? { secretValues: parent.secretValues } : {}),
    invoke: async (call) => {
      const permitted = (await list()).some(
        (spec) =>
          spec.connectionId === call.connectionId && spec.name === call.tool,
      );
      if (!permitted) {
        throw new Error(
          `Connector tool ${call.tool} is not available to this agent`,
        );
      }
      return inner.invoke(call);
    },
    select: (more) =>
      narrow(
        parent,
        names.filter((name) => more.includes(name)),
      ),
    close: async () => {
      if (inner !== parent) await inner.close?.();
    },
  };
}
