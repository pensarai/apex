import type { ToolContext } from "../../agents/offSecAgent/tools/types";
import {
  getSessionAllowedHosts,
  isUrlInSessionScope,
} from "../../http/targetScope";
import {
  getPromptInjectionLibrary,
  redactPromptInjectionPayloads,
} from "../../prompt-injections";
import {
  BurpConnection,
  type TrafficBackend,
  type TrafficInput,
  TrafficStore,
} from "../../traffic";

type TrafficContext = Pick<
  ToolContext,
  | "session"
  | "subagentId"
  | "target"
  | "backends"
  | "secretValues"
  | "credentialManager"
  | "promptInjectionLibrary"
>;
const stores = new WeakMap<TrafficContext, TrafficStore>();
const readers = new WeakMap<
  ToolContext,
  { backend: TrafficBackend; close: () => Promise<void> }
>();

export function localTrafficBackend(
  ctx: ToolContext,
): TrafficBackend | undefined {
  const store = localTraffic(ctx);
  const config = ctx.session.config?.traffic?.burp;
  if (!store || !config || ctx.subagentId) return store;
  const existing = readers.get(ctx);
  if (existing) return existing.backend;
  const connection = new BurpConnection(config.mcpUrl);
  let pending: Promise<unknown> | undefined;
  const backend: TrafficBackend = {
    async search(query) {
      ctx.abortSignal?.throwIfAborted();
      pending ??= (async () => {
        ctx.promptInjectionLibrary ??= await getPromptInjectionLibrary({
          source:
            ctx.promptInjectionLibrarySource ??
            ctx.session.config?.promptInjectionLibrarySource,
        });
        return connection.sync(store, {
          dedicatedProject: config.dedicatedProject,
          origin: ctx.target ?? ctx.session.targets[0],
          limit: 2,
        });
      })();
      let burp: unknown;
      try {
        burp = await pending;
      } catch {
        burp = {
          state:
            "unavailable: check Burp connection, dedicated-project setting and history access",
        };
      } finally {
        pending = undefined;
      }
      const result = await store.search(query);
      return { ...result, burp };
    },
    read: (query) => store.read(query),
    resolveRequest: (id, replacement) => store.resolveRequest(id, replacement),
    snapshot: (id) => store.snapshot(id),
  };
  readers.set(ctx, { backend, close: () => connection.close() });
  return backend;
}

export async function closeLocalTraffic(ctx: ToolContext): Promise<void> {
  const reader = readers.get(ctx);
  readers.delete(ctx);
  await reader?.close();
}

export function localTraffic(ctx: TrafficContext): TrafficStore | undefined {
  if (ctx.backends || !ctx.session.config?.traffic?.enabled) return undefined;
  let store = stores.get(ctx);
  if (!store) {
    store = new TrafficStore(
      ctx.session.rootPath,
      ctx.subagentId ?? "root",
      (text) => {
        let value = text;
        const headers =
          ctx.credentialManager?.listCredentialsWithHeaders() ?? [];
        const credentials =
          ctx.credentialManager
            ?.listReferences()
            .map((ref) => ctx.credentialManager?.resolve(ref.id))
            .filter(Boolean) ?? [];
        const values = (item: unknown): string[] =>
          typeof item === "string"
            ? [item]
            : item && typeof item === "object"
              ? Object.values(item).flatMap(values)
              : [];
        const secrets = [
          ...credentials.flatMap((credential) =>
            credential
              ? values({
                  password: credential.password,
                  apiKey: credential.apiKey,
                  additionalFields: credential.additionalFields,
                  tokens: credential.tokens,
                })
              : [],
          ),
          ...(ctx.secretValues ?? []),
          ...Object.values(ctx.session.config?.headers ?? {}),
          ...headers.flatMap((item) =>
            Object.values(item.tokens.customHeaders),
          ),
        ];
        for (const secret of secrets
          .filter(Boolean)
          .sort((a, b) => b.length - a.length))
          value = value.split(secret).join("[REDACTED]");
        return ctx.promptInjectionLibrary
          ? redactPromptInjectionPayloads(value, ctx.promptInjectionLibrary)
          : value;
      },
      (url) => {
        const scope = {
          ...ctx.session,
          targets: ctx.target
            ? [...ctx.session.targets, ctx.target]
            : ctx.session.targets,
        };
        return (
          getSessionAllowedHosts(scope).length === 0 ||
          isUrlInSessionScope(url, scope)
        );
      },
    );
    stores.set(ctx, store);
  }
  return store;
}

export async function captureTraffic(ctx: ToolContext, input: TrafficInput) {
  const store = localTraffic(ctx);
  if (!store) return undefined;
  try {
    ctx.promptInjectionLibrary ??= await getPromptInjectionLibrary({
      source:
        ctx.promptInjectionLibrarySource ??
        ctx.session.config?.promptInjectionLibrarySource,
    });
    return await store.capture(input);
  } catch {
    return { state: "degraded: traffic redaction unavailable" };
  }
}
