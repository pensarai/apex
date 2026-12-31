import type { StreamTextOnStepFinishCallback, ToolSet } from "ai";
import { WHITEBOX_ENDPOINT_DOCUMENTATION_SYSTEM_PROMPT } from "../agents/whitebox-attack-surface/prompts";
import {
  type AppInfo,
  type DiscoverySummary,
  DiscoverySummarySchema,
} from "../agents/whitebox-attack-surface/types";
import type {
  AIModel,
  CacheMetrics,
  OpenAIReasoningEffort,
  ReasoningSetting,
  ThinkingEffort,
} from "../ai";
import type { AIAuthConfig } from "../ai/utils";
import type { AgentEventBus } from "../eventBus";
import type { AttackSurfaceRegistry } from "../findings/attackSurfaceRegistry";
import type { AgentHooks } from "../harness";
import { inheritRuntime } from "../harness/inheritRuntime";
import {
  inProcessSubagentSpawner,
  type SpawnOptions,
  type SubagentSpawner,
  spawnBatch,
} from "../harness/subagentSpawner";
import { newSessionId } from "../id/id";
import type {
  ConsolidatedEndpoint,
  FrameworkId,
} from "../integrations/surface/types";
import { createLogger } from "../logger/structured";
import type { SessionInfo } from "../session";
import { scopedLogger } from "../util/lazyLogger";

const log = scopedLogger(() => createLogger("endpoint-documentation-agent"));
const DRAIN_GRACE_MS = 30_000;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/**
 * Per-app fan-out concurrency — the maximum number of endpoint agents a single
 * app may *schedule* at once. The number that actually *run* concurrently is
 * additionally bounded across ALL apps by the workflow-level `agentLimiter`
 * (see {@link SharedAgentOptions.agentLimiter}); without that shared gate this
 * per-app cap multiplied by the app-level concurrency, so a repo with many apps
 * could run ~50 endpoint agents at once.
 */
const ENDPOINT_DOCUMENTATION_CONCURRENCY = 10;

/**
 * A shared concurrency gate (e.g. a `p-limit` instance). When provided, every
 * endpoint/discovery CodeAgent run is funneled through it so the TOTAL number of
 * concurrently-running agents across all apps stays bounded regardless of how
 * many apps/endpoints the repo has.
 */
export type AgentConcurrencyLimiter = <T>(fn: () => Promise<T>) => Promise<T>;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

interface SharedAgentOptions {
  codebasePath: string;
  model: AIModel;
  session: SessionInfo;
  authConfig?: AIAuthConfig;
  abortSignal?: AbortSignal;
  eventBus?: AgentEventBus;
  attackSurfaceRegistry?: AttackSurfaceRegistry;
  onStepFinish?: StreamTextOnStepFinishCallback<ToolSet>;
  onCacheMetrics?: (metrics: CacheMetrics) => void;
  openAIReasoningEffort?: OpenAIReasoningEffort | null;
  reasoning?: ReasoningSetting;
  enableThinking?: boolean;
  thinkingEffort?: ThinkingEffort | null;
  projectThreatModel?: string;
  /** Parent subagent id for hierarchy tracking on emitted lifecycle events. */
  parentSubagentId?: string;
  /**
   * Optional shared gate bounding total concurrent agents across the whole
   * workflow. When omitted, agents run ungated (per-app cap only).
   */
  agentLimiter?: AgentConcurrencyLimiter;
  /** Fan-out spawner. Defaults to the in-process spawner. */
  subagentSpawner?: SubagentSpawner;
  /**
   * The caller's full {@link AgentHooks} (backends, middleware, usage
   * recorder, stream ids, inbox transports, extra tools, sandbox), forwarded
   * to every per-endpoint CodeAgent this app documents.
   */
  hooks?: AgentHooks;
  mintChildId?: (name: string) => string;
}

interface EndpointDocumentationInput extends SharedAgentOptions {
  app: AppInfo;
  endpoint: ConsolidatedEndpoint;
  frameworks: FrameworkId[];
  endpointArtifactsDir: string;
}

export interface AppEndpointDocumentationInput extends SharedAgentOptions {
  app: AppInfo;
  endpoints: ConsolidatedEndpoint[];
  frameworks: FrameworkId[];
  /** The app's endpoint artifact directory; each child is refused over the invalid files it wrote there. */
  endpointArtifactsDir: string;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function getDocumentMethod(endpoint: ConsolidatedEndpoint): string[] {
  return endpoint.kind === "page" ? ["PAGE"] : endpoint.method;
}

export function buildEndpointDocumentationObjective(opts: {
  app: AppInfo;
  codebasePath: string;
  endpoint: ConsolidatedEndpoint;
  frameworks: FrameworkId[];
}): string {
  const { app, codebasePath, endpoint, frameworks } = opts;

  const frameworkLabel =
    frameworks.length > 0 ? frameworks.join(", ") : "unknown";

  // Apex's downstream storage convention is method="PAGE" for renderable
  // pages. Surface emits the raw HTTP method (e.g. "GET") with kind="page";
  // we translate at this write boundary so the surface integration layer
  // stays a pure pass-through.
  const documentMethod = getDocumentMethod(endpoint);
  const methodDisplay = documentMethod.join(",");
  const methodValue = JSON.stringify(
    documentMethod.length === 1 ? documentMethod[0] : documentMethod,
  );
  const endpointType =
    endpoint.kind === "page" ? "web-endpoint" : "api-endpoint";

  // gRPC methods arrive from surface with a non-http transport and a `grpc`
  // metadata object. Surface gives serviceFqn/method/streamingType; the agent
  // may enrich the remaining optional grpc fields from the source.
  const isGrpc = !!endpoint.transport && endpoint.transport !== "http";
  const grpcSection = isGrpc
    ? `
## gRPC (deterministically extracted by surface)

This endpoint is a **gRPC method**, not a plain HTTP route. \`routePath\` is the wire path \`/package.Service/Method\` — do NOT glue a host onto it.

- **transport**: ${endpoint.transport}
- **grpc.serviceFqn**: ${endpoint.grpc?.serviceFqn ?? "(derive from routePath)"}
- **grpc.method**: ${endpoint.grpc?.method ?? "(derive from routePath)"}
- **grpc.streamingType**: ${endpoint.grpc?.streamingType ?? "unary"}
`
    : "";
  const grpcInstruction = isGrpc
    ? ` Because this is a gRPC method, ALSO pass \`transport: "${endpoint.transport}"\` and a \`grpc\` object built from the values above (\`serviceFqn\`, \`method\`, \`streamingType\`, plus \`schemaSource: "proto"\`); you MAY add \`reflectionAvailable\` or \`frontingGatewayOperation\` when the source makes them clear.`
    : "";

  const auth = endpoint.auth.length > 0 ? endpoint.auth.join(", ") : "none";
  const authPrefill = endpoint.auth.length > 0;

  return `# Document Endpoint: ${methodDisplay} ${endpoint.path}

## Codebase
- **Repository root:** ${codebasePath}
- **App:** ${app.name}
- **App location:** ${app.location}
- **Framework(s):** ${frameworkLabel}

## Endpoint (deterministically extracted by surface)

- **method**: ${methodDisplay}
- **routePath**: ${endpoint.path}
- **file**: ${endpoint.file}:${endpoint.line}
- **handler**: ${endpoint.handler}
- **endpointType**: ${endpointType}
- **auth signals**: ${auth}
- **prefilled authRequired**: ${authPrefill}
${grpcSection}
## Task

Document this **single endpoint** by calling \`document_endpoint\` exactly once. Use the deterministic fields above as-is for \`appName\` (\`"${app.name}"\`), \`routePath\`, \`method\` (\`${methodValue}\`), \`endpointType\` (\`"${endpointType}"\`), \`file\`, \`line\`, and \`handler\`.${grpcInstruction} The remaining fields you must produce yourself:

- **authRequired**: start from the prefilled value above. Override only after reading the middleware chain at the indicated file when the signals are genuinely ambiguous.
- **description**: 1–2 sentences explaining what this endpoint does in plain English. Read the handler at \`${endpoint.file}:${endpoint.line}\` to ground it.
- **riskLevel**: \`CRITICAL\` for auth/payment/admin or unauthenticated state-changing routes; \`HIGH\` for authenticated user-data mutations; \`MEDIUM\` for general; \`LOW\` for static/public reads.

Do NOT pass \`pentestObjectives\` — \`document_endpoint\` generates them automatically.

## Scope

This agent is responsible for **exactly one** endpoint. Do not document other endpoints. Do not enumerate routes. Your tool registry blocks \`list_files\`, \`grep\`, and \`document_app\` so this is enforced at the tool layer too.

## Workflow

1. \`read_file\` the handler at \`${endpoint.file}:${endpoint.line}\` (use a small line range — you don't need the whole file).
2. Optionally read the middleware referenced by auth signals if you need to refine \`authRequired\`.
3. Call \`document_endpoint\` once with the fields above.
4. Call \`response\` with \`{ endpointsDocumented: 1, summary: "<one-line summary>" }\`.
`;
}

// ---------------------------------------------------------------------------
// Per-endpoint agent runner
// ---------------------------------------------------------------------------

function endpointDocumentationSpawnOptions(
  opts: EndpointDocumentationInput,
): SpawnOptions<DiscoverySummary> {
  const {
    codebasePath,
    app,
    endpoint,
    frameworks,
    endpointArtifactsDir,
    model,
    session,
    authConfig,
    abortSignal,
    eventBus,
    attackSurfaceRegistry,
    onStepFinish,
    onCacheMetrics,
    openAIReasoningEffort,
    reasoning,
    enableThinking,
    thinkingEffort,
    projectThreatModel,
    parentSubagentId,
    hooks,
    mintChildId,
  } = opts;

  const displayMethod = getDocumentMethod(endpoint);
  const displayName = `${app.name}: ${displayMethod.join(",")} ${endpoint.path}`;
  const subagentId = mintChildId ? mintChildId(displayName) : newSessionId();

  const objective = buildEndpointDocumentationObjective({
    app,
    codebasePath,
    endpoint,
    frameworks,
  });

  return {
    spec: {
      type: "agent",
      agent: "code-agent",
      task: objective,
      input: {
        codebasePath,
        system: WHITEBOX_ENDPOINT_DOCUMENTATION_SYSTEM_PROMPT,
        // Hard-exclude tools an endpoint documentation agent must never use:
        // - document_app: Phase 1 owns app discovery.
        // - list_files / grep: route enumeration is surface's job; without this,
        //   soft prompt guidance gets overridden by the model's discovery instinct
        //   and the agent orients-first, looking like a discovery pass.
        excludeTools: ["document_app", "list_files", "grep"],
        responseSchema: DiscoverySummarySchema,
        endpointArtifactsDir,
      },
    },
    runtime: {
      projectThreatModel,
      attackSurfaceRegistry,
      findingPolicy: hooks?.findingPolicy,
      model,
      session,
      authConfig,
      abortSignal,
      enableThinking,
      thinkingEffort,
      openAIReasoningEffort,
      reasoning,
      onStepFinish,
      onCacheMetrics,
      sandbox: hooks?.sandbox,
      ...inheritRuntime(hooks ?? {}),
      // These children run with the default tool protocol, not the parent's.
      toolProtocol: undefined,
    },
    subagentId,
    subagentName: displayName,
    parentBus: eventBus,
    parentSubagentId,
    lifecycleInput: {
      app: app.name,
      type: "endpointDocumentation",
      method: displayMethod,
      path: endpoint.path,
    },
    // The child's history writes must land before the workflow returns.
    drainGraceMs: DRAIN_GRACE_MS,
  };
}

// ---------------------------------------------------------------------------
// App-level fan-out
// ---------------------------------------------------------------------------

export async function runAppEndpointDocumentation(
  opts: AppEndpointDocumentationInput,
): Promise<void> {
  const { endpoints, ...shared } = opts;
  if (endpoints.length === 0) return;

  const spawner = opts.subagentSpawner ?? inProcessSubagentSpawner;

  const requests = endpoints.map((endpoint) =>
    endpointDocumentationSpawnOptions({ ...shared, endpoint }),
  );
  const results = await spawnBatch(
    spawner,
    requests,
    {
      concurrency: ENDPOINT_DOCUMENTATION_CONCURRENCY,
      abortSignal: opts.abortSignal,
    },
    opts.agentLimiter,
  );
  let anyFailed = false;
  for (const [index, result] of results.entries()) {
    if (result.status === "rejected") {
      anyFailed = true;
      log.error(
        `"${requests[index]!.subagentId}" FAILED`,
        result.reason instanceof Error ? result.reason : undefined,
        { error: String(result.reason) },
      );
    }
  }

  // Surface per-endpoint failure to the workflow so per-app status reflects
  // it. Each endpoint already emits its own subagent-complete (failed); this
  // throw lets the workflow's outer catch set appAnyTaskFailed, matching the
  // legacy spawnDiscoveryAgent path's failure propagation.
  if (anyFailed) {
    throw new Error(
      `One or more endpoint documentation agents failed for app ${opts.app.name}`,
    );
  }
}
