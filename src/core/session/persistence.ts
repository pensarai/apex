/**
 * Session Persistence — Subagent I/O
 *
 * Single source of truth for writing AND reading subagent data.
 * Both saveSubagentData (write) and loadSubagents (read) share the
 * same path constants and filename conventions so they can never drift.
 *
 * Directory key: subagents live under `{rootPath}/subagents/{key}/`, where
 * `key` is a session id (`ses_…`) for `spawn_pentest_agent` workers, or a
 * stable slot id (`pentest-agent-N`) for the swarm.
 */

import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { compactedHistoryNotice } from "../ai";
import type { InboundMessage } from "../harness/inbox";
import type { RecordedEvent } from "../harness/recordedEvents";
import { createLogger } from "../logger/structured";
import {
  renderToolOutput,
  restoreToolOutput,
  toolOutputId,
} from "../tools/toolOutput";
import { scopedLogger } from "../util/lazyLogger";
import { fixToolOutputs, getSessionRoot, type SessionInfo } from "./index";

export type { SessionInfo };

import type { ModelMessage } from "ai";
import type { ObjectiveResult } from "../agents/pentest/core";
import type { GrpcPentestContext } from "../attack-surface/grpcSchema";
import {
  type Check,
  type CheckAssignment,
  deriveCheckId,
  readCheck,
} from "../checks";
import { newSessionId, type SessionID } from "../id/id";
import type { AuthenticationInfo } from "./types";

const log = scopedLogger(() => createLogger("session:persistence"));

// ---------------------------------------------------------------------------
// Shared path constants — used by both writer and reader
// ---------------------------------------------------------------------------

const SUBAGENTS_DIR = "subagents";
const MANIFEST_FILE = "agent-manifest.json";

// ---------------------------------------------------------------------------
// Types (previously in loader.ts — canonical home is now here)
// ---------------------------------------------------------------------------

/**
 * Saved subagent data format
 */
interface SavedSubagentData {
  agentName: string;
  timestamp: string;
  target?: string;
  objective?: string;
  vulnerabilityClass?: string;
  toolCallCount?: number;
  stepCount?: number;
  findingsCount?: number;
  reportedFindings?: string[];
  objectiveResults?: ObjectiveResult[];
  status?: string;
  error?: string;
  messages?: ModelMessage[];
  /** System prompt used for this agent run (for training data export) */
  systemPrompt?: string;
  /** Initial user prompt / task assignment (for training data export) */
  userPrompt?: string;
}

/**
 * UI-compatible message format
 */
export interface UIMessage {
  role: "user" | "assistant" | "tool";
  content: string;
  createdAt: Date;
  toolCallId?: string;
  toolName?: string;
  args?: Record<string, unknown>;
  result?: unknown;
  status?: "pending" | "completed" | "error";
}

/**
 * Information needed to resume a paused agent
 */
interface ResumeInfo {
  target: string;
  objective: string;
  vulnerabilityClass: string;
  authenticationInfo?: AuthenticationInfo;
}

/**
 * UI-compatible subagent format
 */
export interface UISubagent {
  id: string;
  name: string;
  type: "attack-surface" | "pentest";
  target: string;
  messages: UIMessage[];
  createdAt: Date;
  status: "pending" | "completed" | "failed" | "paused" | "canceled";
  resumeInfo?: ResumeInfo;
}

// ---------------------------------------------------------------------------
// Subagent data persistence (write)
// ---------------------------------------------------------------------------

export interface SubagentSaveInput {
  agentName: string;
  target: string;
  objective?: string;
  vulnerabilityClass?: string;
  status: string;
  error?: string;
  findingsCount?: number;
  reportedFindings?: string[];
  objectiveResults?: ObjectiveResult[];
  /** Raw AI SDK messages from onStepFinish (e.response.messages) */
  messages: ModelMessage[];
  /** System prompt used for this agent (for training data export) */
  systemPrompt?: string;
  /** Initial user prompt / task assignment (for training data export) */
  userPrompt?: string;
}

/** Read a subagent's persisted messages by directory key (session id or slot id). */
export function loadSubagentMessages(
  session: SessionInfo,
  key: string,
): ModelMessage[] {
  // Primary: base class step persistence (written incrementally, survives aborts)
  const stepPath = join(session.rootPath, SUBAGENTS_DIR, key, "messages.json");
  if (existsSync(stepPath)) {
    try {
      return JSON.parse(readFileSync(stepPath, "utf-8")) as ModelMessage[];
    } catch {
      // Fall through to snapshot
    }
  }
  // Fallback: old snapshot format (pre-split sessions)
  const snapshotPath = join(session.rootPath, SUBAGENTS_DIR, `${key}.json`);
  if (!existsSync(snapshotPath)) return [];
  try {
    const data = JSON.parse(
      readFileSync(snapshotPath, "utf-8"),
    ) as SavedSubagentData;
    return data.messages ?? [];
  } catch {
    return [];
  }
}

/** Saves the system prompt a subagent was first sent, beside its messages. */
export function saveSubagentSystemPrompt(
  session: SessionInfo,
  key: string,
  system: string,
): void {
  const dir = join(session.rootPath, SUBAGENTS_DIR, key);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "system.txt"), system);
}

/** The system prompt a subagent was first sent, or undefined for one saved before it was kept. */
export function loadSubagentSystemPrompt(
  session: SessionInfo,
  key: string,
): string | undefined {
  const path = join(session.rootPath, SUBAGENTS_DIR, key, "system.txt");
  return existsSync(path) ? readFileSync(path, "utf-8") : undefined;
}

/**
 * The events a subagent's runs recorded, oldest first: none for one that
 * recorded none, undefined when the log cannot be read.
 */
export function loadSubagentEvents(
  session: SessionInfo,
  key: string,
): RecordedEvent[] | undefined {
  const path = join(session.rootPath, SUBAGENTS_DIR, key, "events.jsonl");
  if (!existsSync(path)) return [];
  try {
    return readFileSync(path, "utf-8")
      .split("\n")
      .filter(Boolean)
      .map((line) => JSON.parse(line) as RecordedEvent);
  } catch {
    return undefined;
  }
}

/** Read external findings from a completed swarm target on resume. */
export function loadSubagentReportedFindings(
  session: SessionInfo,
  key: string,
): string[] | null {
  const snapshotPath = join(session.rootPath, SUBAGENTS_DIR, `${key}.json`);
  if (!existsSync(snapshotPath)) return null;
  try {
    const data = JSON.parse(
      readFileSync(snapshotPath, "utf-8"),
    ) as SavedSubagentData;
    return data.status === "completed" &&
      Array.isArray(data.reportedFindings) &&
      data.reportedFindings.every((finding) => typeof finding === "string")
      ? data.reportedFindings
      : null;
  } catch {
    return null;
  }
}

/** Read completed objective coverage from a swarm target on resume. */
export function loadSubagentObjectiveResults(
  session: SessionInfo,
  key: string,
): ObjectiveResult[] | null {
  const snapshotPath = join(session.rootPath, SUBAGENTS_DIR, `${key}.json`);
  if (!existsSync(snapshotPath)) return null;
  try {
    const data = JSON.parse(
      readFileSync(snapshotPath, "utf-8"),
    ) as SavedSubagentData;
    return data.status === "completed" &&
      Array.isArray(data.objectiveResults) &&
      data.objectiveResults.every(
        (result) =>
          result !== null &&
          typeof result === "object" &&
          typeof result.objective === "string" &&
          typeof result.completed === "boolean" &&
          (result.result === undefined || typeof result.result === "string"),
      )
      ? data.objectiveResults
      : null;
  } catch {
    return null;
  }
}

/** Writes to `{session.rootPath}/{SUBAGENTS_DIR}/{name}.json`. */
export function saveSubagentData(
  session: SessionInfo,
  data: SubagentSaveInput,
): void {
  const subagentsDir = join(session.rootPath, SUBAGENTS_DIR);
  mkdirSync(subagentsDir, { recursive: true });

  let toolCallCount = 0;
  let stepCount = 0;

  for (const msg of data.messages) {
    if (msg.role === "assistant") {
      stepCount++;
      if (Array.isArray(msg.content)) {
        for (const part of msg.content) {
          if (part.type === "tool-call") toolCallCount++;
        }
      }
    }
  }

  const savedData: SavedSubagentData = {
    agentName: data.agentName,
    timestamp: new Date().toISOString(),
    target: data.target,
    objective: data.objective,
    vulnerabilityClass: data.vulnerabilityClass,
    toolCallCount,
    stepCount,
    findingsCount: data.findingsCount ?? 0,
    reportedFindings: data.reportedFindings,
    objectiveResults: data.objectiveResults,
    status: data.status,
    error: data.error,
    messages: data.messages,
    systemPrompt: data.systemPrompt,
    userPrompt: data.userPrompt,
  };

  writeFileSync(
    join(subagentsDir, `${data.agentName}.json`),
    JSON.stringify(savedData, null, 2),
  );
}

// ---------------------------------------------------------------------------
// Agent manifest
// ---------------------------------------------------------------------------

export interface AgentManifestEntry {
  /** Directory key / identity for this subagent — session id or slot id. */
  id: string;
  /** The subagent's session id (`ses_…`) when it has one; mirrors {@link id} for session-keyed subagents. */
  sessionId?: string;
  /** Durable check identity (`check:v1:…`) binding this worker to its exact assignment. */
  checkId?: string;
  /** Versioned check record from `@pensar/apex/checks` for durable assignment matching. */
  check?: Check;
  name: string;
  target: string;
  vulnerabilityClass: string;
  objective: string;
  /** Structured ordered objectives for the assignment (preserved alongside display `objective`). */
  objectives?: string[];
  /** Optional gRPC method context for the assignment. */
  grpc?: GrpcPentestContext;
  authInfo?: Record<string, unknown>;
  status: "running" | "completed" | "failed";
  spawnedAt: string;
  completedAt?: string;
}

/**
 * Write the agent manifest file.
 * The manifest tracks which agents are running/completed so the loader
 * can detect interrupted (paused) agents on resume.
 */
export function writeAgentManifest(
  session: SessionInfo,
  entries: AgentManifestEntry[],
): void {
  const manifestPath = join(session.rootPath, MANIFEST_FILE);
  writeFileSync(manifestPath, JSON.stringify(entries, null, 2));
}

/**
 * Read the current agent manifest, or return empty array if none exists.
 */
export function readAgentManifest(session: SessionInfo): AgentManifestEntry[] {
  const manifestPath = join(session.rootPath, MANIFEST_FILE);
  if (!existsSync(manifestPath)) return [];
  try {
    return JSON.parse(readFileSync(manifestPath, "utf-8"));
  } catch {
    return [];
  }
}

// ---------------------------------------------------------------------------
// Swarm orchestration helpers
// ---------------------------------------------------------------------------

/** A normalized target for the pentest swarm */
export interface SwarmTarget {
  name?: string;
  target: string;
  objectives: string[];
  /**
   * gRPC method context for gRPC/Connect targets. When set, the spawned
   * pentest agent runs the gRPC test battery instead of treating the wire
   * path as an ordinary HTTP route.
   */
  grpc?: GrpcPentestContext;
  /**
   * Optional overrides for the shared `@pensar/apex/checks` assignment record.
   * Any omitted field is derived deterministically from `target`, `objectives`,
   * and `grpc`.
   */
  checkAssignment?: Partial<CheckAssignment>;
}

function serializeGrpcContext(grpc: GrpcPentestContext): string {
  return JSON.stringify([
    grpc.transport,
    grpc.serviceFqn,
    grpc.method,
    grpc.streamingType ?? null,
    grpc.reflectionAvailable ?? null,
    grpc.schemaSource ?? null,
    grpc.host ?? null,
    grpc.frontingGatewayOperation
      ? [
          grpc.frontingGatewayOperation.gatewayType,
          grpc.frontingGatewayOperation.operation,
        ]
      : null,
  ]);
}

/**
 * Derive the versioned `@pensar/apex/checks` record for a swarm target.
 * Captures target, ordered objectives, optional gRPC context, and any explicit
 * `checkAssignment` fields (actor, revision, resource, operation, preconditions).
 */
export function deriveSwarmCheck(target: SwarmTarget): Check {
  const overrides = target.checkAssignment;
  const assignment: CheckAssignment = {
    targetId: overrides?.targetId || target.target || "swarm:target",
    resourceId:
      overrides?.resourceId ||
      (target.grpc
        ? target.grpc.serviceFqn
        : target.target || "swarm:resource"),
    operationId:
      overrides?.operationId ||
      (target.grpc
        ? `grpc:${serializeGrpcContext(target.grpc)}`
        : "swarm:http"),
    actorId: overrides?.actorId || "swarm:default",
    revision: overrides?.revision || "swarm:default",
    preconditions: overrides?.preconditions ? [...overrides.preconditions] : [],
    objectiveId: overrides?.objectiveId || JSON.stringify(target.objectives),
  };
  return {
    version: 1,
    checkId: deriveCheckId(assignment),
    assignment,
  };
}

function verifiedManifestCheckId(entry: AgentManifestEntry): string | null {
  const parsed = readCheck(entry.check);
  if (parsed.state !== "known") return null;
  if (entry.checkId !== undefined && entry.checkId !== parsed.check.checkId) {
    return null;
  }
  return parsed.check.checkId;
}

/**
 * Build initial manifest entries for a swarm of pentest agents.
 * All entries start with status "running".
 *
 * @param mintId Session id factory, `(name, ordinal) => id`. Defaults to a
 * fresh random `ses_` id (ignoring both args) — see
 * `WorkflowSeams.ids` in `../workflows/seams.ts`.
 */
export function buildManifestEntries(
  targets: SwarmTarget[],
  mintId: (name: string, ordinal: number) => string = () => newSessionId(),
): AgentManifestEntry[] {
  return targets.map((t, i) => {
    // Stable id, minted once and persisted; the swarm reuses it on resume so the
    // worker's on-disk dir/messages and `pensar.session.id` stay put.
    const sessionId = mintId(t.name ?? "pentest-worker", i);
    const check = deriveSwarmCheck(t);
    return {
      id: sessionId,
      sessionId,
      checkId: check.checkId,
      check,
      name: `Pentest Agent ${i + 1}`,
      target: t.target,
      vulnerabilityClass: t.objectives[0] || "general",
      objective: t.objectives.join("; "),
      objectives: [...t.objectives],
      ...(t.grpc ? { grpc: t.grpc } : {}),
      status: "running" as const,
      spawnedAt: new Date().toISOString(),
    };
  });
}

/**
 * Reconcile a fresh manifest against the persisted one on resume so each
 * worker's stable `ses_` id survives. Matches by verified durable check
 * identity (`check:v1:...`), never by position or target URL alone. Legacy or
 * malformed entries without a valid check record never match.
 */
export function reconcileManifestOnResume(
  existing: AgentManifestEntry[],
  fresh: AgentManifestEntry[],
): AgentManifestEntry[] {
  const existingByCheckId = new Map<string, AgentManifestEntry[]>();
  for (const prev of existing) {
    const checkId = verifiedManifestCheckId(prev);
    if (!checkId) continue;
    const bucket = existingByCheckId.get(checkId);
    if (bucket) bucket.push(prev);
    else existingByCheckId.set(checkId, [prev]);
  }

  return fresh.map((f) => {
    const checkId = verifiedManifestCheckId(f);
    const prev = checkId ? existingByCheckId.get(checkId)?.shift() : undefined;
    if (!prev) return f;
    if (prev.status === "completed") return prev;
    return {
      ...f,
      id: prev.id,
      sessionId: prev.sessionId ?? prev.id,
      spawnedAt: prev.spawnedAt,
    };
  });
}

/**
 * Return true only when every requested target matches a distinct completed
 * manifest entry by verified durable check identity. Legacy or malformed
 * manifest entries are treated as unknown and never satisfy completion.
 */
export function areAllSwarmTargetsCompleted(
  existing: AgentManifestEntry[],
  targets: SwarmTarget[],
): boolean {
  const completedCounts = new Map<string, number>();
  for (const entry of existing) {
    if (entry.status !== "completed") continue;
    const checkId = verifiedManifestCheckId(entry);
    if (!checkId) continue;
    completedCounts.set(checkId, (completedCounts.get(checkId) ?? 0) + 1);
  }
  for (const target of targets) {
    const { checkId } = deriveSwarmCheck(target);
    const remaining = completedCounts.get(checkId) ?? 0;
    if (remaining <= 0) return false;
    completedCounts.set(checkId, remaining - 1);
  }
  return true;
}

/**
 * Rewrite the agent manifest with final statuses.
 * Uses index-based matching (not target-based) to correctly handle
 * duplicate targets.
 */
export function finalizeManifest(
  session: SessionInfo,
  entries: AgentManifestEntry[],
  results: (unknown | null)[],
): void {
  const finalManifest = entries.map((entry, i) => {
    if (entry.status === "completed") return entry;
    return {
      ...entry,
      status: (results[i] != null ? "completed" : "failed") as
        | "completed"
        | "failed",
      completedAt: new Date().toISOString(),
    };
  });
  writeAgentManifest(session, finalManifest);
}

/**
 * Atomically update a single agent's status in the manifest.
 * Safe under Node.js concurrency — readFileSync + writeFileSync
 * runs synchronously without event loop interleaving.
 */
export function updateManifestEntryStatus(
  session: SessionInfo,
  agentId: string,
  status: "completed" | "failed",
): void {
  const manifest = readAgentManifest(session);
  const updated = manifest.map((e) =>
    e.id === agentId
      ? { ...e, status, completedAt: new Date().toISOString() }
      : e,
  );
  writeAgentManifest(session, updated);
}

export function getCompletedAgentIds(session: SessionInfo): Set<string> {
  const manifest = readAgentManifest(session);
  // Ids are now opaque `ses_` (not `pentest-agent-N`); the manifest is swarm-only, so match on status alone.
  return new Set(
    manifest.filter((e) => e.status === "completed").map((e) => e.id),
  );
}

// ---------------------------------------------------------------------------
// Subagent data loading (read) — previously in loader.ts
// ---------------------------------------------------------------------------

/**
 * Parse a subagent filename (or directory name) to extract agent type and display name.
 *
 * Handles every naming convention the writer has ever used:
 *  - "attack-surface-agent-..."      → attack-surface
 *  - "whitebox-apps-discovery"       → attack-surface
 *  - "pages-<app>" / "apiEndpoints-<app>" / "cloudResourceEndpoints-<app>" → attack-surface (whitebox discovery)
 *  - "threat-model-<app>-<endpoint>" → attack-surface (threat model)
 *  - "pentest-agent-3-..."           → pentest, "Pentest Agent 3"
 *  - "vuln-test-sqli-..."            → pentest (back-compat)
 *  - "orchestrator-..."              → skipped upstream
 *  - fallback                        → pentest
 */
function parseSubagentFilename(filename: string): {
  agentType: UISubagent["type"];
  name: string;
} {
  if (filename.startsWith("attack-surface-agent")) {
    return { agentType: "attack-surface", name: "Attack Surface Discovery" };
  }

  if (filename === "whitebox-apps-discovery") {
    return { agentType: "pentest", name: "Whitebox Apps Discovery" };
  }

  if (filename === "whitebox-incremental") {
    return { agentType: "pentest", name: "Incremental Recon" };
  }

  if (filename.startsWith("pages-")) {
    const appName = filename.replace("pages-", "");
    return { agentType: "pentest", name: `Pages: ${appName}` };
  }

  if (filename.startsWith("apiEndpoints-")) {
    const appName = filename.replace("apiEndpoints-", "");
    return { agentType: "pentest", name: `API Endpoints: ${appName}` };
  }

  if (filename.startsWith("cloudResourceEndpoints-")) {
    const appName = filename.replace("cloudResourceEndpoints-", "");
    return { agentType: "pentest", name: `Cloud Resources: ${appName}` };
  }

  if (filename.startsWith("threat-model-")) {
    // Writer joins app + endpoint with "-" but sanitize preserves dashes,
    // so we can't split reliably. Show the whole trailing portion.
    const rest = filename.replace("threat-model-", "");
    return { agentType: "pentest", name: `Threat Model: ${rest}` };
  }

  const pentestMatch = filename.match(/^pentest-agent-(\d+)/);
  if (pentestMatch) {
    return {
      agentType: "pentest",
      name: `Pentest Agent ${pentestMatch[1]}`,
    };
  }

  const codingMatch = filename.match(/^coding-agent-(\d+)/);
  if (codingMatch) {
    return {
      agentType: "pentest",
      name: `Coding Agent ${codingMatch[1]}`,
    };
  }

  if (filename === "auth-agent") {
    return { agentType: "pentest", name: "Auth Agent" };
  }

  // Legacy convention: vuln-test-{vulnClass}-...
  if (filename.startsWith("vuln-test-")) {
    const parts = filename.replace("vuln-test-", "").split("-");
    const vulnClass = parts[0] || "generic";
    const vulnClassFormatted = vulnClass
      .replace(/-/g, " ")
      .replace(/\b\w/g, (c) => c.toUpperCase());
    return {
      agentType: "pentest",
      name: `${vulnClassFormatted} Test`,
    };
  }

  if (filename.startsWith("orchestrator-")) {
    return { agentType: "pentest", name: "Orchestrator Summary" };
  }

  // Session-id-keyed subagent; disk alone has no label, so use a generic one.
  if (filename.startsWith("ses_")) {
    return { agentType: "pentest", name: "Pentest Worker" };
  }

  return { agentType: "pentest", name: filename.split("-")[0] || "Unknown" };
}

/**
 * AI SDK v6 persists tool outputs on `response.messages` (e.g. `messages.json`)
 * as `{ type: "json", value }` or `{ type: "text", value }`. Streaming
 * `tool-result` events use the raw `execute()` return value. Normalize here so
 * resumed operator sessions render the same summaries as a live run.
 */
function unwrapAiSdkToolOutput(output: unknown): unknown {
  if (output === null || typeof output !== "object") return output;
  const o = output as Record<string, unknown>;
  switch (o.type) {
    case "json":
    case "error-json":
      if ("value" in o) return o.value;
      break;
    case "text":
    case "error-text":
      if (typeof o.value === "string") return o.value;
      break;
    case "execution-denied":
      return o.reason ?? "Tool execution denied";
  }
  return output;
}

/**
 * Two-pass: collect tool results by toolCallId, then emit UIMessage[]
 * with tool-call messages enriched with their results.
 */
function convertMessagesToUI(
  messages: ModelMessage[],
  baseTime: Date,
): UIMessage[] {
  const uiMessages: UIMessage[] = [];
  let messageIndex = 0;

  const toolResults = new Map<string, unknown>();
  for (const msg of messages) {
    if (Array.isArray(msg.content)) {
      for (const part of msg.content) {
        if (part.type === "tool-result" && part.toolCallId) {
          toolResults.set(part.toolCallId, unwrapAiSdkToolOutput(part.output));
        }
      }
    }
  }

  for (const msg of messages) {
    const createdAt = new Date(baseTime.getTime() + messageIndex * 1000);
    messageIndex++;

    if (typeof msg.content === "string") {
      uiMessages.push({
        role: msg.role as "user" | "assistant" | "tool",
        content: msg.content,
        createdAt,
      });
    } else if (Array.isArray(msg.content)) {
      for (const part of msg.content) {
        if (part.type === "text" && part.text) {
          uiMessages.push({
            role: "assistant",
            content: part.text,
            createdAt,
          });
        } else if (part.type === "tool-call") {
          const input = part.input as Record<string, unknown> | undefined;
          const toolDescription =
            typeof input?.toolCallDescription === "string"
              ? input.toolCallDescription
              : part.toolName || "tool";
          const hasResult = part.toolCallId
            ? toolResults.has(part.toolCallId)
            : false;
          const result = part.toolCallId
            ? toolResults.get(part.toolCallId)
            : undefined;
          const resultText =
            typeof result === "string"
              ? result
              : result != null &&
                  typeof result === "object" &&
                  "value" in (result as Record<string, unknown>) &&
                  typeof (result as Record<string, unknown>).value === "string"
                ? ((result as Record<string, unknown>).value as string)
                : undefined;
          const cancelled =
            typeof resultText === "string" &&
            resultText.toLowerCase().includes("cancelled");
          // A tool-call with no matching tool-result means the agent was
          // interrupted mid-step; surface that instead of silently falling
          // through to "completed".
          const interrupted = !hasResult;
          uiMessages.push({
            role: "tool",
            content: toolDescription,
            createdAt,
            toolCallId: part.toolCallId,
            toolName: part.toolName,
            args: input,
            result: interrupted ? "Interrupted" : result,
            status: cancelled || interrupted ? "error" : "completed",
          });
        }
      }
    }
  }

  return uiMessages;
}

export function convertModelMessagesToUI(
  messages: ModelMessage[],
): UIMessage[] {
  return convertMessagesToUI(messages, new Date());
}

/**
 * Load all subagent data from disk and merge with the agent manifest.
 *
 * This is the single reader for subagent state. It:
 *  1. Reads all .json files from {rootPath}/{SUBAGENTS_DIR}/
 *  2. Discovers subdirectories with messages.json (no snapshot .json)
 *  3. Reads the agent manifest from {rootPath}/{MANIFEST_FILE}
 *  4. Matches manifest entries to loaded files by agentName === entry.id
 *  5. Marks matched "running" manifest entries as "paused"
 *  6. Creates paused stubs for unmatched "running" manifest entries
 */
export function loadSubagents(rootPath: string): UISubagent[] {
  const subagentsPath = join(rootPath, SUBAGENTS_DIR);

  // Swarm workers are keyed by opaque `ses_` ids that only get a generic
  // filename label; resolve the human name from the manifest instead.
  const manifestNameById = new Map<string, string>();
  {
    const manifestPath = join(rootPath, MANIFEST_FILE);
    if (existsSync(manifestPath)) {
      try {
        const manifest: AgentManifestEntry[] = JSON.parse(
          readFileSync(manifestPath, "utf-8"),
        );
        for (const entry of manifest)
          manifestNameById.set(entry.id, entry.name);
      } catch {
        // Malformed manifest — fall back to filename-derived labels.
      }
    }
  }

  // --- Load files ---
  const subagents: UISubagent[] = [];
  /** Map from agentName → index in subagents[] for manifest matching */
  const agentNameIndex = new Map<string, number>();

  if (existsSync(subagentsPath)) {
    const files = readdirSync(subagentsPath).filter((f) => f.endsWith(".json"));

    files.sort();

    for (const file of files) {
      // Skip orchestrator summary files — not real subagents
      if (file.startsWith("orchestrator-")) continue;

      try {
        const filePath = join(subagentsPath, file);
        const data = JSON.parse(
          readFileSync(filePath, "utf-8"),
        ) as SavedSubagentData;

        const { agentType, name } = parseSubagentFilename(file);
        const timestamp = new Date(data.timestamp);

        // Read messages from base class step persistence (primary),
        // fall back to snapshot's messages field (old sessions)
        const agentName = data.agentName;
        const stepPath = join(subagentsPath, agentName, "messages.json");
        let messages: UIMessage[];
        if (existsSync(stepPath)) {
          try {
            const raw = JSON.parse(
              readFileSync(stepPath, "utf-8"),
            ) as ModelMessage[];
            messages = convertMessagesToUI(raw, timestamp);
          } catch {
            messages = convertMessagesToUI(data.messages ?? [], timestamp);
          }
        } else {
          messages = convertMessagesToUI(data.messages ?? [], timestamp);
        }

        let status: "pending" | "completed" | "failed" | "canceled" =
          "completed";
        switch (data.status) {
          case "canceled":
          case "failed":
          case "completed":
          case "pending":
            status = data.status;
            break;
          default:
            if (
              typeof data.findingsCount === "number" &&
              data.findingsCount < 0
            ) {
              status = "failed";
            }
            break;
        }

        agentNameIndex.set(data.agentName, subagents.length);
        subagents.push({
          id: data.agentName,
          name:
            manifestNameById.get(data.agentName) ??
            (data.agentName === "attack-surface-agent"
              ? "Attack Surface Discovery"
              : name),
          type: agentType,
          target: data.target || "Unknown",
          messages,
          createdAt: timestamp,
          status,
        });
      } catch (e) {
        log.error(
          `Failed to load subagent file ${file}`,
          e instanceof Error ? e : undefined,
          { error: String(e) },
        );
      }
    }

    // Some agents (threat model, whitebox discovery, coding agents) only
    // persist messages.json via the base class but never call
    // saveSubagentData(). Scan for subdirectories with messages.json
    // that have no matching top-level snapshot .json file.
    const entries = readdirSync(subagentsPath, { withFileTypes: true });
    for (const dirent of entries) {
      if (!dirent.isDirectory()) continue;
      const entry = dirent.name;
      if (agentNameIndex.has(entry)) continue;
      if (entry.endsWith("-tasks") || entry.endsWith("-plan")) continue;

      const messagesPath = join(subagentsPath, entry, "messages.json");
      try {
        const raw = JSON.parse(
          readFileSync(messagesPath, "utf-8"),
        ) as ModelMessage[];
        if (!Array.isArray(raw) || raw.length === 0) continue;

        const { agentType, name } = parseSubagentFilename(entry);
        const timestamp = statSync(messagesPath).mtime;
        const messages = convertMessagesToUI(raw, timestamp);

        agentNameIndex.set(entry, subagents.length);
        subagents.push({
          id: entry,
          name: manifestNameById.get(entry) ?? name,
          type: agentType,
          target: "Unknown",
          messages,
          createdAt: timestamp,
          status: "completed",
        });
      } catch {
        // Skip directories without a readable messages.json
      }
    }
  }

  // --- Merge with manifest ---
  const manifestPath = join(rootPath, MANIFEST_FILE);
  if (existsSync(manifestPath)) {
    try {
      const manifest: AgentManifestEntry[] = JSON.parse(
        readFileSync(manifestPath, "utf-8"),
      );
      for (const entry of manifest) {
        if (entry.status !== "running") continue;

        const resumeInfo: ResumeInfo = {
          target: entry.target,
          objective: entry.objective,
          vulnerabilityClass: entry.vulnerabilityClass,
          authenticationInfo: entry.authInfo as AuthenticationInfo | undefined,
        };

        // Match by agentName === manifest entry.id (both are "pentest-agent-{N}")
        const existingIndex = agentNameIndex.get(entry.id);

        if (existingIndex !== undefined) {
          subagents[existingIndex] = {
            ...subagents[existingIndex],
            status: "paused",
            resumeInfo,
          };
        } else {
          subagents.push({
            id: entry.id,
            name: entry.name,
            type: "pentest",
            target: entry.target,
            messages: [],
            createdAt: new Date(entry.spawnedAt),
            status: "paused",
            resumeInfo,
          });
        }
      }
    } catch (e) {
      log.error(
        "Failed to load agent manifest",
        e instanceof Error ? e : undefined,
        { error: String(e) },
      );
    }
  }

  return subagents;
}

// ---------------------------------------------------------------------------
// Console rehydration — rebuild on-disk session state from the Console DB
// ---------------------------------------------------------------------------
// Apex can't import `@console/*`, so the session tree is supplied via an
// injected `fetchTree` callback and its shape is declared inline below.

/** A persisted agent message row (Console `agent_messages`). */
interface ConsoleMessageRow {
  id: string;
  sessionId: string;
  role: "user" | "assistant" | "system";
  sequence: number;
  stepSeq: number | null;
  data: unknown;
  providerOptions?: ModelMessage["providerOptions"];
  createdAt: string | Date;
}

/** A persisted agent part row (Console `agent_parts`). */
export interface ConsolePartRow {
  id: string;
  messageId: string;
  sessionId: string;
  index: number;
  type: "text" | "tool" | "file" | "subagent_ref" | "compaction" | "reasoning";
  toolCallId: string | null;
  s3Key: string | null;
  data: unknown;
  createdAt: string | Date;
}

/** One session node (root or descendant) of a Console session tree. */
export interface ConsoleSessionNode {
  session: {
    id: string;
    agentType: string;
    parentSessionId: string | null;
    status: string;
    metadata?: unknown;
  };
  messages: ConsoleMessageRow[];
  parts: ConsolePartRow[];
}

/**
 * The full session tree returned by `agentApi.execution.getSessionTree`.
 * Mirrors the Console shape without importing it.
 */
export interface ConsoleSessionTree extends ConsoleSessionNode {
  descendants: ConsoleSessionNode[];
}

/** Result of rehydration: the on-disk root plus in-memory model messages. */
export interface RehydrateResult {
  rootPath: string;
  /** Root-session model messages, ready for the agent constructor. */
  messages: ModelMessage[];
  /** childSessionId → that subagent's model messages. */
  subagentMessages: Map<string, ModelMessage[]>;
  /** The root run's recorded events: pass them to the constructor as `recordedEvents` with `messages`, so its trackers know what it did. */
  recordedEvents: RecordedEvent[];
  /** childSessionId → that subagent's recorded events, its own descendants' included. */
  subagentRecordedEvents: Map<string, RecordedEvent[]>;
}

// --- Part-data shapes (mirror @pensar/core executionTypes, declared inline) --

interface TextPartData {
  text: string;
  preview?: string;
}
interface ReasoningPartData {
  text: string;
  providerMetadata?: Record<string, unknown>;
}
type ToolOutput = string | { s3Key: string; preview: string };
interface ToolStatePending {
  status: "pending" | "running";
  input: Record<string, unknown>;
}
interface ToolStateCompleted {
  status: "completed";
  input: Record<string, unknown>;
  output: ToolOutput;
}
interface ToolStateError {
  status: "error";
  input: Record<string, unknown>;
  errorMessage: string;
}
type ToolState = ToolStatePending | ToolStateCompleted | ToolStateError;
interface ToolPartData {
  toolCallId: string;
  tool: string;
  state: ToolState;
  /** The text sent in place of this result once it was cleared to free context; replayed as is. */
  cleared?: string;
  /** The tool's full return value, as its tool-result event carried it, so the files the model's text names can be restored. */
  fullOutput?: unknown;
}
interface CompactionPartData {
  kind: "summary" | "reset";
  summary: string;
  pinnedToolCallIds: string[];
  /** The user message sent in place of the dropped history; absent from compactions recorded before it was kept. */
  prompt?: string;
  /** Whether the restart resent the latest user message after the prompt; absent from compactions recorded before it was kept. */
  replayedLatestUser?: boolean;
}

/** Resolve a tool output blob to the AI-SDK structured tool-result `output`. */
function toolOutputToModelOutput(output: ToolOutput): {
  type: "text";
  value: string;
} {
  if (typeof output === "string") return { type: "text", value: output };
  // S3-offloaded: the inline preview is enough for resume context.
  return { type: "text", value: output.preview };
}

/**
 * Convert one Console message + its ordered parts into AI-SDK `ModelMessage`s.
 * An assistant message can expand into two: the assistant turn, followed by a
 * `tool` message for completed tool-results. `subagent_ref` parts are spawn
 * markers only — the child transcript lives in its own file.
 */
function consoleMessageToModelMessages(
  message: ConsoleMessageRow,
  parts: ConsolePartRow[],
): ModelMessage[] {
  const ordered = [...parts].sort((a, b) => a.index - b.index);

  if (message.role === "user" || message.role === "system") {
    const text = ordered
      .filter((p) => p.type === "text")
      .map((p) => (p.data as TextPartData | null)?.text ?? "")
      .join("");
    return [
      {
        role: message.role,
        content: text,
        ...(message.providerOptions && {
          providerOptions: message.providerOptions,
        }),
      },
    ];
  }

  const assistantContent: Array<Record<string, unknown>> = [];
  const toolResults: Array<Record<string, unknown>> = [];

  for (const part of ordered) {
    if (part.type === "text") {
      const text = (part.data as TextPartData | null)?.text ?? "";
      if (text) assistantContent.push({ type: "text", text });
    } else if (part.type === "reasoning") {
      // An offloaded block holds only a preview inline; a signed block must replay whole or not at all.
      if (part.s3Key) continue;
      const { text, providerMetadata } = part.data as ReasoningPartData;
      assistantContent.push({
        type: "reasoning",
        text,
        ...(providerMetadata ? { providerOptions: providerMetadata } : {}),
      });
    } else if (part.type === "tool") {
      const tool = part.data as ToolPartData | null;
      if (!tool) continue;
      assistantContent.push({
        type: "tool-call",
        toolCallId: tool.toolCallId,
        toolName: tool.tool,
        input: tool.state.input ?? {},
      });
      // A recorded clearing replaces a finished result, failed or not, as it did live.
      if (
        tool.cleared !== undefined &&
        (tool.state.status === "completed" || tool.state.status === "error")
      ) {
        toolResults.push({
          type: "tool-result",
          toolCallId: tool.toolCallId,
          toolName: tool.tool,
          output: { type: "text", value: tool.cleared },
        });
      } else if (tool.state.status === "completed") {
        toolResults.push({
          type: "tool-result",
          toolCallId: tool.toolCallId,
          toolName: tool.tool,
          output: toolOutputToModelOutput(tool.state.output),
        });
      } else if (tool.state.status === "error") {
        toolResults.push({
          type: "tool-result",
          toolCallId: tool.toolCallId,
          toolName: tool.tool,
          output: {
            type: "text",
            value: `tool failed: ${tool.state.errorMessage}`,
          },
        });
      }
      // pending/running tool-calls are repaired below (repairOrphanToolCalls).
    }
    // `file` and `subagent_ref` parts are not inlined into model messages.
  }

  const out: ModelMessage[] = [];
  // A step stopped mid-thinking never reached the live history, and its reasoning alone is no turn a provider accepts.
  if (assistantContent.some((part) => part.type !== "reasoning")) {
    out.push({ role: "assistant", content: assistantContent } as ModelMessage);
  }
  if (toolResults.length > 0) {
    out.push({ role: "tool", content: toolResults } as ModelMessage);
  }
  return out;
}

function latestCompaction(
  messages: ConsoleMessageRow[],
  partsByMessage: Map<string, ConsolePartRow[]>,
): { sequence: number; data: CompactionPartData } | undefined {
  for (const message of [...messages].reverse()) {
    const part = (partsByMessage.get(message.id) ?? [])
      .filter((p) => p.type === "compaction")
      .sort((a, b) => b.index - a.index)[0];
    if (part)
      return {
        sequence: message.sequence,
        data: part.data as CompactionPartData,
      };
  }
  return undefined;
}

function compactionNotice(data: CompactionPartData): ModelMessage {
  return {
    role: "user",
    content:
      data.prompt ??
      (data.kind === "summary"
        ? compactedHistoryNotice(data.summary)
        : "The conversation before this point was discarded to fit the context window."),
  };
}

/** What a compaction keeps verbatim: its message onward, the user message it replayed, and the calls it replayed. */
function retainedAfterCompaction(
  messages: ConsoleMessageRow[],
  partsByMessage: Map<string, ConsolePartRow[]>,
  boundary: { sequence: number; data: CompactionPartData },
): ConsoleMessageRow[] {
  const pinned = new Set(boundary.data.pinnedToolCallIds);
  // The restart resent the latest user message after its prompt; an older record without the flag assumes it did.
  const replayedUser =
    boundary.data.replayedLatestUser === false
      ? undefined
      : messages.findLast(
          (message) =>
            message.role === "user" && message.sequence < boundary.sequence,
        );
  // The restart resent its pending approvals as one tail, from the first pinned call on, with any user message inside it.
  const firstPinned = messages.find((message) =>
    (partsByMessage.get(message.id) ?? []).some(
      (part) => part.toolCallId !== null && pinned.has(part.toolCallId),
    ),
  );
  return messages.filter(
    (message) =>
      message.sequence >= boundary.sequence ||
      message === replayedUser ||
      (firstPinned !== undefined && message.sequence >= firstPinned.sequence),
  );
}

/**
 * Convert a whole Console session node (root or descendant) to ModelMessages,
 * starting from its latest compaction when it has one.
 */
function nodeToModelMessages(node: ConsoleSessionNode): ModelMessage[] {
  const partsByMessage = new Map<string, ConsolePartRow[]>();
  for (const part of node.parts) {
    const arr = partsByMessage.get(part.messageId);
    if (arr) arr.push(part);
    else partsByMessage.set(part.messageId, [part]);
  }

  const messages = [...node.messages].sort((a, b) => a.sequence - b.sequence);
  const boundary = latestCompaction(messages, partsByMessage);
  const out: ModelMessage[] = boundary ? [compactionNotice(boundary.data)] : [];
  for (const message of boundary
    ? retainedAfterCompaction(messages, partsByMessage, boundary)
    : messages) {
    const converted = consoleMessageToModelMessages(
      message,
      partsByMessage.get(message.id) ?? [],
    );
    // A restart prompt that is the latest user message already resent it.
    const resent =
      boundary !== undefined &&
      boundary.data.replayedLatestUser === undefined &&
      boundary.data.prompt !== undefined &&
      message.sequence < boundary.sequence &&
      converted.length === 1 &&
      converted[0]?.role === "user" &&
      converted[0].content === boundary.data.prompt;
    if (!resent) out.push(...converted);
  }
  return out;
}

/**
 * Repair orphan tool-calls left by a mid-step crash by synthesizing a
 * "process terminated" tool-result for each. Only mutates the in-memory
 * message list handed to the agent constructor — DB rows are untouched.
 */
export function repairOrphanToolCalls(
  messages: ModelMessage[],
): ModelMessage[] {
  const resolved = new Set<string>();
  for (const msg of messages) {
    if (msg.role !== "tool" || !Array.isArray(msg.content)) continue;
    for (const part of msg.content as Array<Record<string, unknown>>) {
      if (part.type === "tool-result" && typeof part.toolCallId === "string") {
        resolved.add(part.toolCallId);
      }
    }
  }

  const result: ModelMessage[] = [];
  for (const msg of messages) {
    result.push(msg);
    if (msg.role !== "assistant" || !Array.isArray(msg.content)) continue;

    const orphanResults: Array<Record<string, unknown>> = [];
    for (const part of msg.content as Array<Record<string, unknown>>) {
      if (
        part.type === "tool-call" &&
        typeof part.toolCallId === "string" &&
        !resolved.has(part.toolCallId)
      ) {
        resolved.add(part.toolCallId);
        orphanResults.push({
          type: "tool-result",
          toolCallId: part.toolCallId,
          toolName: part.toolName,
          output: { type: "text", value: "tool failed: process terminated" },
        });
      }
    }
    if (orphanResults.length > 0) {
      result.push({ role: "tool", content: orphanResults } as ModelMessage);
    }
  }
  return result;
}

/** Repairs tool results and orphan calls; consecutive user turns stay separate, as they were sent. */
function finalizeResumeMessages(messages: ModelMessage[]): ModelMessage[] {
  return fixToolOutputs(repairOrphanToolCalls(messages));
}

const SAVED_OUTPUT_REFERENCE = /tool-output:([0-9a-f-]{36})/g;

/** Every text the live run could have saved for this result: the file name is a hash of it, so only the right one matches. */
function savedOutputCandidates(tool: ToolPartData): string[] {
  const { fullOutput, state } = tool;
  const candidates: string[] = [];
  if (typeof fullOutput === "string") candidates.push(fullOutput);
  else if (fullOutput !== null && typeof fullOutput === "object")
    candidates.push(renderToolOutput(fullOutput), JSON.stringify(fullOutput));
  if (state.status === "completed" && typeof state.output === "string")
    candidates.push(state.output);
  if (state.status === "error")
    candidates.push(state.errorMessage, `tool failed: ${state.errorMessage}`);
  return candidates;
}

/**
 * The model's text for a result (a bounded preview or a clearing notice) names
 * the file its full output was saved to in the original run's logs. Writes each
 * such file in the restored session from the output the tree holds, so the
 * replayed text still resolves. Only a text whose hash is the named id is
 * written; without one the reference stays dead, as live would leave it once
 * its logs were gone.
 */
function restoreToolOutputFiles(node: ConsoleSessionNode, logsDir: string) {
  for (const part of node.parts) {
    if (part.type !== "tool") continue;
    const tool = part.data as ToolPartData | null;
    if (!tool) continue;
    const modelText = [
      tool.state.status === "completed" && typeof tool.state.output === "string"
        ? tool.state.output
        : "",
      tool.cleared ?? "",
    ].join("\n");
    const ids = new Set(
      [...modelText.matchAll(SAVED_OUTPUT_REFERENCE)].map((match) => match[1]),
    );
    if (ids.size === 0) continue;
    const candidates = savedOutputCandidates(tool);
    for (const id of ids) {
      const text = candidates.find(
        (candidate) => toolOutputId(tool.toolCallId, candidate) === id,
      );
      if (text === undefined) {
        log.warn("A tool result's saved output is not in the session tree", {
          sessionId: node.session.id,
          toolCallId: tool.toolCallId,
        });
        continue;
      }
      try {
        restoreToolOutput(logsDir, tool.toolCallId, text);
      } catch (error) {
        // The reference stays dead, as live would leave it once its logs were gone.
        log.warn("Could not restore a tool result's saved output", {
          sessionId: node.session.id,
          toolCallId: tool.toolCallId,
          error: error instanceof Error ? error.message : String(error),
        });
      }
    }
  }
}

/** A stored tool output as the tool returned it, as far as the row holds it. */
function storedResult(tool: ToolPartData): unknown {
  if (tool.fullOutput !== undefined) return tool.fullOutput;
  if (tool.state.status !== "completed") return undefined;
  const { output } = tool.state;
  // Only a preview survived: the result's own facts (status, success) are not known, so it cannot count as evidence.
  if (typeof output !== "string")
    return { unavailable: true, preview: output.preview };
  try {
    return JSON.parse(output);
  } catch {
    return output;
  }
}

/** A delivered inbox row as the message the agent was handed. */
function deliveredMessage(
  message: ConsoleMessageRow,
  parts: ConsolePartRow[],
): InboundMessage | undefined {
  const data = message.data as Record<string, unknown> | null;
  if (message.role !== "user" || typeof data?.origin !== "string") return;
  if (!data.deliveredAt || data.cancelledAt) return;
  const text = parts
    .filter((part) => part.type === "text")
    .sort((a, b) => a.index - b.index)
    .map((part) => (part.data as TextPartData | null)?.text ?? "")
    .join("");
  return {
    id: message.id,
    origin: data.origin,
    from: {
      userId: data.authorId,
      sessionId: data.fromSessionId,
      name: data.senderName,
      jobId: data.fromJobId,
      relation: data.relation,
    },
    text,
    ...(data.outcome !== undefined && { outcome: data.outcome }),
    ...(data.kind !== undefined && { kind: data.kind }),
    createdAt: new Date(message.createdAt).toISOString(),
  } as InboundMessage;
}

function nodeRecordedEvents(
  node: ConsoleSessionNode,
  subagentId: string | undefined,
): RecordedEvent[] {
  const partsByMessage = new Map<string, ConsolePartRow[]>();
  for (const part of node.parts) {
    const arr = partsByMessage.get(part.messageId);
    if (arr) arr.push(part);
    else partsByMessage.set(part.messageId, [part]);
  }
  const own = subagentId ? { subagentId } : {};
  const events: RecordedEvent[] = [];
  for (const message of [...node.messages].sort(
    (a, b) => a.sequence - b.sequence,
  )) {
    const parts = partsByMessage.get(message.id) ?? [];
    const delivered = deliveredMessage(message, parts);
    if (delivered) {
      events.push({
        event: "message-delivered",
        payload: { message: delivered, ...own },
      });
      continue;
    }
    for (const part of [...parts].sort((a, b) => a.index - b.index)) {
      if (part.type !== "tool") continue;
      const tool = part.data as ToolPartData | null;
      if (!tool) continue;
      const { toolCallId, tool: toolName, state } = tool;
      events.push({
        event: "tool-call-complete",
        payload: { toolCallId, toolName, args: state.input, ...own },
      });
      if (state.status === "completed")
        events.push({
          event: "tool-result",
          payload: { toolCallId, toolName, result: storedResult(tool), ...own },
        });
      else if (state.status === "error")
        events.push({
          event: "tool-result",
          payload: {
            toolCallId,
            toolName,
            result: { type: "error-text", value: state.errorMessage },
            ...own,
          },
        });
    }
  }
  return events;
}

/** Every session below `parentId` in a tree's flat list of descendants. */
function descendantsOf(
  parentId: string,
  nodes: readonly ConsoleSessionNode[],
): ConsoleSessionNode[] {
  const children = nodes.filter(
    (node) => node.session.parentSessionId === parentId,
  );
  return children.flatMap((child) => [
    child,
    ...descendantsOf(child.session.id, nodes),
  ]);
}

/**
 * The events a session's run recorded, rebuilt from its whole tree: every
 * tool call, its result as the tool returned it, and every delivered inbox
 * message, past any compaction and whatever was cleared from the model's
 * history. Pass them as the continued agent's `recordedEvents`, so its
 * trackers rebuild through the handlers they use live. The root's events
 * carry no `subagentId`, as live; a descendant's carry its session id.
 *
 * @knipignore Console imports this from `@pensar/apex/core/session/persistence`.
 */
export function recordedEventsFromConsoleTree(
  tree: ConsoleSessionTree,
): RecordedEvent[] {
  return [
    ...nodeRecordedEvents(tree, undefined),
    ...tree.descendants.flatMap((node) =>
      nodeRecordedEvents(node, node.session.id),
    ),
  ];
}

/** Atomic JSON write: write to a temp sibling then rename into place. */
function atomicWriteJson(filePath: string, value: unknown): void {
  mkdirSync(join(filePath, ".."), { recursive: true });
  const tmp = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  writeFileSync(tmp, JSON.stringify(value, null, 2), "utf-8");
  renameSync(tmp, filePath);
}

/**
 * Rebuild a session's on-disk state (session.json, messages.json, and each
 * descendant's subagents/{childSessionId}/messages.json) from an
 * already-fetched Console session tree, and return the same messages
 * in-memory for the agent constructor. Prefer over {@link rehydrateFromConsole}
 * when the caller already holds the tree.
 *
 * @knipignore Console imports this from `@pensar/apex/src/core/session/persistence`;
 * nothing in this repo calls it, so knip would otherwise report it as dead.
 */
export function rehydrateFromConsoleTree(
  sessionId: SessionID,
  tree: ConsoleSessionTree,
): RehydrateResult {
  const rootPath = getSessionRoot(sessionId);

  const rootMessages = finalizeResumeMessages(nodeToModelMessages(tree));
  restoreToolOutputFiles(tree, join(rootPath, "logs"));

  // Only write the stub if session.json doesn't exist yet, so we don't
  // clobber the richer metadata sessions.create() already wrote.
  const sessionJsonPath = join(rootPath, "session.json");
  if (!existsSync(sessionJsonPath)) {
    atomicWriteJson(sessionJsonPath, {
      id: tree.session.id,
      agentType: tree.session.agentType,
      parentSessionId: tree.session.parentSessionId,
      status: tree.session.status,
      metadata: tree.session.metadata ?? null,
    });
  }

  atomicWriteJson(join(rootPath, "messages.json"), rootMessages);

  const subagentMessages = new Map<string, ModelMessage[]>();
  const subagentRecordedEvents = new Map<string, RecordedEvent[]>();
  for (const descendant of tree.descendants) {
    const childId = descendant.session.id;
    const childMessages = finalizeResumeMessages(
      nodeToModelMessages(descendant),
    );
    restoreToolOutputFiles(
      descendant,
      join(rootPath, SUBAGENTS_DIR, childId, "logs"),
    );
    subagentMessages.set(childId, childMessages);
    subagentRecordedEvents.set(
      childId,
      recordedEventsFromConsoleTree({
        ...descendant,
        descendants: descendantsOf(childId, tree.descendants),
      }),
    );
    atomicWriteJson(
      join(rootPath, SUBAGENTS_DIR, childId, "messages.json"),
      childMessages,
    );
  }

  return {
    rootPath,
    messages: rootMessages,
    subagentMessages,
    recordedEvents: recordedEventsFromConsoleTree(tree),
    subagentRecordedEvents,
  };
}
