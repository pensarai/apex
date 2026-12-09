import { z } from "zod";
import { apiRequest } from "./apiClient";
import type { SiemTriageResult } from "./siemTriage";

export interface IncidentSummary {
  id: string;
  url: string;
  provider: "datadog";
  externalId: string;
  title: string;
  ruleName: string | null;
  sourceSeverity: string | null;
  sourceUrl: string | null;
  occurredAt: string;
  lastSeenAt: string;
  occurrenceCount: number;
  status: "open" | "resolved" | "dismissed";
  triageStatus: "pending" | "running" | "completed" | "failed";
  verdict: SiemTriageResult["verdict"] | null;
  confidence: SiemTriageResult["confidence"] | null;
  assessedSeverity: SiemTriageResult["severity"] | null;
  triageSummary: string | null;
}

export const IncidentResolutionReason = z.enum([
  "fixed-manually",
  "fixed-by-agent",
  "risk-accepted",
  "false-positive",
  "expected-activity",
  "duplicate",
  "other",
]);

interface IncidentStatusUpdate {
  status: "resolved" | "dismissed";
  reason: z.infer<typeof IncidentResolutionReason>;
  note?: string;
}

interface IncidentStatusUpdateResult {
  id: string;
  status: IncidentSummary["status"];
  resolutionReason: IncidentStatusUpdate["reason"] | null;
  resolutionNote: string | null;
  resolvedAt: string | null;
  resolvedBy: string | null;
}

export interface IncidentDetail extends IncidentSummary {
  /** Present when the Console deployment supports code-remediation work items. */
  codeRemediations?: Array<{
    id: string;
    issueId: string;
    issueLabel: string | null;
    recommendation: SiemTriageResult["remediation"][number];
    verdict: SiemTriageResult["verdict"];
    createdAt: string;
  }>;
  workspaceId: string;
  integrationId: string | null;
  message: string | null;
  tags: string[];
  entities: {
    ips: string[];
    hosts: string[];
    users: string[];
    services: string[];
    urls: string[];
  };
  rawPayload: Record<string, unknown>;
  triageResult: SiemTriageResult | null;
  triageError: string | null;
  sessionId: string | null;
  triageStartedAt: string | null;
  triageCompletedAt: string | null;
  resolutionReason?: IncidentStatusUpdate["reason"] | null;
  resolutionNote?: string | null;
  resolvedAt: string | null;
  resolvedBy: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface IncidentListOptions {
  limit?: number;
  cursor?: string;
  verdict?: NonNullable<IncidentSummary["verdict"]>;
  status?: IncidentSummary["status"];
  triageStatus?: IncidentSummary["triageStatus"];
}

export interface IncidentPage {
  incidents: Array<
    IncidentSummary & { eventCount: number; firstOccurredAt: string }
  >;
  nextCursor: string | null;
}

export interface IncidentEventPage {
  events: IncidentSummary[];
  nextCursor: string | null;
}

export interface IncidentLogPage {
  sessionId: string | null;
  parts: Array<{
    id: string;
    sessionId: string;
    messageId: string;
    sequence: number;
    index: number;
    role: "user" | "assistant" | "system";
    messageData: Record<string, unknown> | null;
    stepSeq: number | null;
    type: string;
    toolCallId: string | null;
    data: Record<string, unknown> | null;
    hasAttachment: boolean;
    createdAt: string;
    updatedAt: string;
  }>;
  nextCursor: string | null;
}

function queryString(options: object): string {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(options)) {
    if (value !== undefined) query.set(key, String(value));
  }
  const encoded = query.toString();
  return encoded ? `?${encoded}` : "";
}

export function listIncidents(
  options: IncidentListOptions = {},
): Promise<IncidentPage> {
  return apiRequest("GET", `/incidents${queryString(options)}`);
}

export function listIncidentEvents(
  options: IncidentListOptions & { groupOf?: string } = {},
): Promise<IncidentEventPage> {
  return apiRequest("GET", `/incidents/events${queryString(options)}`);
}

export function getIncident(incidentId: string): Promise<IncidentDetail> {
  return apiRequest("GET", `/incidents/${encodeURIComponent(incidentId)}`);
}

export function updateIncidentStatus(
  incidentId: string,
  decision: IncidentStatusUpdate,
): Promise<IncidentStatusUpdateResult> {
  return apiRequest(
    "PATCH",
    `/incidents/${encodeURIComponent(incidentId)}`,
    decision,
  );
}

export function listIncidentLogs(
  incidentId: string,
  options: Pick<IncidentListOptions, "limit" | "cursor"> = {},
): Promise<IncidentLogPage> {
  return apiRequest(
    "GET",
    `/incidents/${encodeURIComponent(incidentId)}/logs${queryString(options)}`,
  );
}

export function getIncidentLogAttachment(
  incidentId: string,
  partId: string,
): Promise<{ downloadUrl: string; expiresIn: number }> {
  return apiRequest(
    "GET",
    `/incidents/${encodeURIComponent(incidentId)}/logs/${encodeURIComponent(partId)}/attachment`,
  );
}
