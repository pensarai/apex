/**
 * REST API client for the Pensar attack surface (apps & endpoints).
 *
 * Wraps the apps/endpoints routes on the console's issues-api Lambda
 * (`/{proxy+}` API Gateway).
 *
 * All routes are scoped to the selected workspace via the X-Workspace-Id
 * header (see apiClient).
 *
 * Endpoint surface:
 *   GET    /apps
 *   POST   /apps
 *   GET    /apps/:appId
 *   PATCH  /apps/:appId
 *   DELETE /apps/:appId
 *   GET    /apps/:appId/endpoints
 *   POST   /apps/:appId/endpoints
 *   GET    /endpoints/:endpointId
 *   PATCH  /endpoints/:endpointId
 *   DELETE /endpoints/:endpointId
 */

import { apiRequest } from "./apiClient";

// ── Enums ────────────────────────────────────────────────────────────

export type ApplicationType =
  | "ui"
  | "api-service"
  | "web-application"
  | "full-stack"
  | "domain"
  | "subdomain"
  | "database"
  | "cloud-resource"
  | "storage";

export type EndpointType =
  | "api-endpoint"
  | "web-endpoint"
  | "auth-endpoint"
  | "database"
  | "file-storage"
  | "asset";

export const ENDPOINT_TRANSPORTS = [
  "http",
  "grpc",
  "grpc_web",
  "connect",
] as const;

export type EndpointTransport = (typeof ENDPOINT_TRANSPORTS)[number];

// ── Types ────────────────────────────────────────────────────────────

export interface AppSummary {
  id: string;
  name: string;
  type: string | null;
  framework: string | null;
  workspaceId: string;
  domainId: string | null;
  domainUrl: string | null;
  createdAt: string;
}

export interface AppDetail extends AppSummary {
  description: string;
  disallowedActions: string | null;
}

/**
 * Lean endpoint shape used by list/search responses. Heavy prose
 * (description, full objectives list, businessLogic, threatModel,
 * authentication details) is omitted to keep paginated responses well
 * clear of the 6 MB Lambda response cap. Fetch
 * {@link getEndpoint} for the full {@link EndpointDetail}.
 */
export interface EndpointSummary {
  id: string;
  endpoint: string;
  transport: EndpointTransport | null;
  type: string | null;
  applicationId: string;
  location: string | null;
  riskScore: number | null;
  objectivesCount: number;
  authRequired: boolean | null;
  createdAt: string;
}

export interface EndpointDetail extends EndpointSummary {
  description: string;
  objectives: string[];
  startLineNumber: number | null;
  endLineNumber: number | null;
  authenticationRequired: {
    required: boolean;
    details: string | null;
  } | null;
  riskScoreBreakdown: {
    score: number;
    explanation: string;
    breakdown: {
      exposure: number;
      dataSensitivity: number;
      functionCriticality: number;
      securityIndicators: number;
    };
  } | null;
  businessLogic: string | null;
  threatModel: string | null;
}

export interface ListAppsPage {
  apps: AppSummary[];
  hasMore: boolean;
  limit: number;
  offset: number;
}

export interface ListEndpointsPage {
  endpoints: EndpointSummary[];
  hasMore: boolean;
  limit: number;
  offset: number;
}

export interface CreateAppInput {
  name: string;
  description: string;
  type?: ApplicationType;
  framework?: string;
  domainId?: string;
  disallowedActions?: string;
}

export interface UpdateAppInput {
  name?: string;
  description?: string;
  type?: ApplicationType | null;
  framework?: string | null;
  domainId?: string | null;
  disallowedActions?: string | null;
}

export interface CreateEndpointInput {
  endpoint: string;
  description: string;
  type?: EndpointType;
  transport?: EndpointTransport;
  location?: string;
  startLineNumber?: number;
  endLineNumber?: number;
  objectives?: string[];
  authenticationRequired?: {
    required: boolean;
    details?: string | null;
  };
  businessLogic?: string;
  threatModel?: string;
}

export interface UpdateEndpointInput {
  /** Move the endpoint to a different application within the workspace. */
  applicationId?: string;
  endpoint?: string;
  description?: string;
  type?: EndpointType | null;
  transport?: EndpointTransport;
  location?: string | null;
  startLineNumber?: number | null;
  endLineNumber?: number | null;
  objectives?: string[];
  authenticationRequired?: {
    required: boolean;
    details?: string | null;
  } | null;
  businessLogic?: string | null;
  threatModel?: string | null;
}

export interface DeleteResult {
  success: boolean;
  appId?: string;
  endpointId?: string;
}

// ── Apps ─────────────────────────────────────────────────────────────

export interface ListAppsOptions {
  limit?: number;
  offset?: number;
}

/**
 * List apps in the selected workspace. Always paginated to avoid the
 * 6 MB Lambda / 10 MB API Gateway response cap on large tenants. Default
 * page size is 100 (max 200); use {@link listAppsAll} to auto-paginate.
 */
export async function listApps(opts?: ListAppsOptions): Promise<ListAppsPage> {
  const params = new URLSearchParams();
  if (opts?.limit !== undefined) params.set("limit", String(opts.limit));
  if (opts?.offset !== undefined) params.set("offset", String(opts.offset));
  const qs = params.toString();
  return apiRequest<ListAppsPage>("GET", `/apps${qs ? `?${qs}` : ""}`);
}

/** Auto-paginate {@link listApps} until exhaustion. */
export async function listAppsAll(): Promise<AppSummary[]> {
  const all: AppSummary[] = [];
  let offset = 0;
  for (;;) {
    const page = await listApps({ limit: 200, offset });
    all.push(...page.apps);
    if (!page.hasMore) break;
    offset += page.limit;
  }
  return all;
}

export async function getApp(appId: string): Promise<AppDetail> {
  return apiRequest<AppDetail>("GET", `/apps/${appId}`);
}

export async function createApp(data: CreateAppInput): Promise<AppDetail> {
  return apiRequest<AppDetail>("POST", "/apps", data);
}

export async function updateApp(
  appId: string,
  data: UpdateAppInput,
): Promise<AppDetail> {
  return apiRequest<AppDetail>("PATCH", `/apps/${appId}`, data);
}

export async function deleteApp(appId: string): Promise<DeleteResult> {
  return apiRequest<DeleteResult>("DELETE", `/apps/${appId}`);
}

// ── Endpoints ────────────────────────────────────────────────────────

export interface ListEndpointsFilters {
  type?: EndpointType;
  minRiskScore?: number;
  limit?: number;
  offset?: number;
}

/**
 * List endpoints in an application. Always paginated to avoid the 6 MB
 * Lambda / 10 MB API Gateway response cap — endpoint rows carry heavy
 * prose columns (threatModel, businessLogic, description, objectives).
 * Default page size is 100 (max 200); use {@link listEndpointsAll} to
 * auto-paginate.
 */
export async function listEndpoints(
  appId: string,
  filters?: ListEndpointsFilters,
): Promise<ListEndpointsPage> {
  const params = new URLSearchParams();
  if (filters?.type) params.set("type", filters.type);
  if (filters?.minRiskScore !== undefined) {
    params.set("minRiskScore", String(filters.minRiskScore));
  }
  if (filters?.limit !== undefined) params.set("limit", String(filters.limit));
  if (filters?.offset !== undefined) {
    params.set("offset", String(filters.offset));
  }

  const qs = params.toString();
  const path = `/apps/${appId}/endpoints${qs ? `?${qs}` : ""}`;
  return apiRequest<ListEndpointsPage>("GET", path);
}

/** Auto-paginate {@link listEndpoints} until exhaustion. */
export async function listEndpointsAll(
  appId: string,
  filters?: Omit<ListEndpointsFilters, "limit" | "offset">,
): Promise<EndpointSummary[]> {
  const all: EndpointSummary[] = [];
  let offset = 0;
  for (;;) {
    const page = await listEndpoints(appId, {
      ...filters,
      limit: 200,
      offset,
    });
    all.push(...page.endpoints);
    if (!page.hasMore) break;
    offset += page.limit;
  }
  return all;
}

export async function getEndpoint(endpointId: string): Promise<EndpointDetail> {
  return apiRequest<EndpointDetail>("GET", `/endpoints/${endpointId}`);
}

export async function createEndpoint(
  appId: string,
  data: CreateEndpointInput,
): Promise<EndpointDetail> {
  return apiRequest<EndpointDetail>("POST", `/apps/${appId}/endpoints`, data);
}

export async function updateEndpoint(
  endpointId: string,
  data: UpdateEndpointInput,
): Promise<EndpointDetail> {
  return apiRequest<EndpointDetail>("PATCH", `/endpoints/${endpointId}`, data);
}

export async function deleteEndpoint(
  endpointId: string,
): Promise<DeleteResult> {
  return apiRequest<DeleteResult>("DELETE", `/endpoints/${endpointId}`);
}

export interface ComponentThreatFields {
  title: string;
  category:
    | "spoofing"
    | "tampering"
    | "repudiation"
    | "information-disclosure"
    | "denial-of-service"
    | "elevation-of-privilege";
  scenario: string;
  impact: string;
  severity: "critical" | "high" | "medium" | "low" | null;
  likelihood: "low" | "medium" | "high";
  likelihoodRationale: string;
}

interface ComponentThreat extends ComponentThreatFields {
  id: string;
}

export function listComponents() {
  return apiRequest<{
    components: { id: string; name: string; kind: string }[];
  }>("GET", "/components");
}

function componentThreatsPath(componentId: string) {
  return `/components/${encodeURIComponent(componentId)}/threats`;
}

export function listComponentThreats(componentId: string) {
  return apiRequest<{ threats: ComponentThreat[] }>(
    "GET",
    componentThreatsPath(componentId),
  );
}

export function createComponentThreat(
  componentId: string,
  fields: ComponentThreatFields,
) {
  return apiRequest<ComponentThreat>(
    "POST",
    componentThreatsPath(componentId),
    fields,
  );
}

export function updateComponentThreat(
  componentId: string,
  threatId: string,
  fields: Partial<ComponentThreatFields>,
) {
  return apiRequest<ComponentThreat>(
    "PATCH",
    `${componentThreatsPath(componentId)}/${encodeURIComponent(threatId)}`,
    fields,
  );
}

export function deleteComponentThreat(componentId: string, threatId: string) {
  return apiRequest<{ id: string }>(
    "DELETE",
    `${componentThreatsPath(componentId)}/${encodeURIComponent(threatId)}`,
  );
}

// ── Search (Tier 1: substring ILIKE) ─────────────────────────────────

export interface SearchAppsOptions {
  type?: ApplicationType;
  limit?: number;
  offset?: number;
}

export interface SearchAppsResult {
  apps: AppSummary[];
  hasMore: boolean;
  limit: number;
  offset: number;
  query: string;
}

export async function searchApps(
  query: string,
  opts?: SearchAppsOptions,
): Promise<SearchAppsResult> {
  const params = new URLSearchParams({ q: query });
  if (opts?.type) params.set("type", opts.type);
  if (opts?.limit !== undefined) params.set("limit", String(opts.limit));
  if (opts?.offset !== undefined) params.set("offset", String(opts.offset));
  return apiRequest<SearchAppsResult>(
    "GET",
    `/search/apps?${params.toString()}`,
  );
}

export interface SearchEndpointsOptions {
  /** Scope to a single application. Default: search across the workspace. */
  applicationId?: string;
  type?: EndpointType;
  minRiskScore?: number;
  authRequired?: boolean;
  limit?: number;
  offset?: number;
}

export interface SearchEndpointsResult {
  endpoints: EndpointSummary[];
  hasMore: boolean;
  limit: number;
  offset: number;
  query: string;
}

export async function searchEndpoints(
  query: string,
  opts?: SearchEndpointsOptions,
): Promise<SearchEndpointsResult> {
  const params = new URLSearchParams({ q: query });
  if (opts?.applicationId) params.set("applicationId", opts.applicationId);
  if (opts?.type) params.set("type", opts.type);
  if (opts?.minRiskScore !== undefined) {
    params.set("minRiskScore", String(opts.minRiskScore));
  }
  if (opts?.authRequired !== undefined) {
    params.set("authRequired", opts.authRequired ? "true" : "false");
  }
  if (opts?.limit !== undefined) params.set("limit", String(opts.limit));
  if (opts?.offset !== undefined) params.set("offset", String(opts.offset));
  return apiRequest<SearchEndpointsResult>(
    "GET",
    `/search/endpoints?${params.toString()}`,
  );
}
