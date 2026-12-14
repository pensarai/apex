/**
 * REST API client for the Pensar system topology (the recon map).
 *
 * Endpoint surface:
 *   GET    /topology
 *   GET    /topology/records/:id
 *   GET    /topology/records/:id/versions
 *   POST   /topology/records
 *   PUT    /topology/records/:id
 *   DELETE /topology/records/:id
 *   POST   /topology/records/:id/versions/:version/restore
 *   GET    /apps/:appId/topology
 */

import { apiRequest } from "./apiClient";

export interface TopologyRecordVersion {
  record: Record<string, unknown>;
  version: number;
}

export interface TopologyListFilters {
  recordType?: string;
  boundary?: string;
  applicationId?: string;
  cursor?: string;
  limit?: number;
  format?: "mermaid";
}

export interface TopologyPage {
  run: Record<string, unknown> | null;
  records: Record<string, unknown>[];
  nextCursor: string | null;
}

export interface AppTopology {
  component: Record<string, unknown>;
  boundaryChain: Record<string, unknown>[];
  flowsIn: Record<string, unknown>[];
  flowsOut: Record<string, unknown>[];
  controls: Record<string, unknown>[];
  threats: Record<string, unknown>[];
}

export async function listTopology(
  filters: TopologyListFilters = {},
): Promise<TopologyPage> {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(filters))
    if (value !== undefined) params.set(key, String(value));
  const qs = params.toString();
  return apiRequest<TopologyPage>("GET", `/topology${qs ? `?${qs}` : ""}`);
}

export async function getTopologyRecord(
  id: string,
  opts: { includeVersions?: boolean } = {},
): Promise<{ record: Record<string, unknown>; versions?: unknown[] }> {
  return apiRequest(
    "GET",
    `/topology/records/${id}${opts.includeVersions ? "?includeVersions=true" : ""}`,
  );
}

export async function listTopologyVersions(id: string): Promise<unknown> {
  return apiRequest("GET", `/topology/records/${id}/versions`);
}

export async function getAppTopology(appId: string): Promise<AppTopology> {
  return apiRequest<AppTopology>("GET", `/apps/${appId}/topology`);
}

export async function createTopologyRecord(
  body: Record<string, unknown>,
): Promise<TopologyRecordVersion> {
  return apiRequest("POST", "/topology/records", body);
}

/** Only the fields in `body` change. */
export async function updateTopologyRecord(
  id: string,
  body: Record<string, unknown>,
): Promise<TopologyRecordVersion> {
  return apiRequest("PUT", `/topology/records/${id}`, body);
}

export async function excludeTopologyRecord(
  id: string,
  reason: string,
): Promise<{ excluded: boolean; version: number }> {
  return apiRequest("DELETE", `/topology/records/${id}`, { reason });
}

export async function restoreTopologyVersion(
  id: string,
  version: number,
): Promise<TopologyRecordVersion> {
  return apiRequest(
    "POST",
    `/topology/records/${id}/versions/${version}/restore`,
  );
}
