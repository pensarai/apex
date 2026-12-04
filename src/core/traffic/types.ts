import { z } from "zod";

export const TrafficConfigSchema = z.object({
  enabled: z.boolean(),
  proxy: z
    .object({
      url: z.string().url(),
      caFile: z.string().optional(),
      browserIgnoreHTTPSErrors: z.boolean().default(false),
      commands: z.boolean().default(false),
    })
    .optional(),
  burp: z
    .object({
      mcpUrl: z.string().url(),
      dedicatedProject: z.boolean().default(false),
    })
    .optional(),
});
export type TrafficConfig = z.infer<typeof TrafficConfigSchema>;
export type TrafficSource = "http" | "browser" | "burp-live" | "burp-xml";
export type TrafficHeaders = Array<{ name: string; value: string }>;
export type TrafficBodyState =
  | "complete"
  | "omitted"
  | "truncated"
  | "redacted";

export interface TrafficInput {
  source: TrafficSource;
  url: string;
  urlInferred?: boolean;
  method: string;
  requestHeaders?: TrafficHeaders;
  requestBody?: string;
  requestBodyState?: TrafficBodyState;
  responseHeaders?: TrafficHeaders;
  responseBody?: string;
  responseBodyState?: TrafficBodyState;
  status?: number;
  resourceType?: string;
  observedAt?: string;
  generation?: string;
  replayOf?: string;
  redirectOf?: string;
  sourceRef?: string;
  fidelity?: string;
}

export interface TrafficBody {
  text: string;
  state: TrafficBodyState;
  bytes: number;
  sha256: string;
}

export interface TrafficRecord
  extends Omit<TrafficInput, "requestBody" | "responseBody"> {
  version: 1;
  id: string;
  owner: string;
  importedAt: string;
  urlRedacted: boolean;
  requestHeaders: TrafficHeaders;
  responseHeaders: TrafficHeaders;
  requestBody: TrafficBody;
  responseBody: TrafficBody;
}

export interface TrafficQuery {
  cursor?: number;
  limit?: number;
  url?: string;
  method?: string;
  status?: number;
  source?: TrafficSource;
  includeStatic?: boolean;
}

export interface TrafficRead {
  id: string;
  section?:
    | "metadata"
    | "requestHeaders"
    | "responseHeaders"
    | "requestBody"
    | "responseBody";
  offset?: number;
  bytes?: number;
}

export interface TrafficReplay {
  url: string;
  method: string;
  headers: Record<string, string>;
  body?: string;
  replayOf: string;
  requiredHeaders?: string[];
}

export interface TrafficBackend {
  search(query: TrafficQuery): Promise<unknown>;
  read(query: TrafficRead): Promise<unknown>;
  resolveRequest(
    id: string,
    replacement?: {
      url?: string;
      body?: string;
      headers?: Record<string, string>;
    },
  ): Promise<TrafficReplay>;
  snapshot(
    id: string,
  ): Promise<{ id: string; content: string; sha256: string }>;
}

export const TRAFFIC_LIMITS = {
  records: 10_000,
  retainedBytes: 64 * 1024 * 1024,
  bodyBytes: 256 * 1024,
  headersBytes: 16 * 1024,
  searchBytes: 4096,
  readBytes: 12 * 1024,
  windowBytes: 8192,
} as const;
