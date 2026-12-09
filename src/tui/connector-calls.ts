import { existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { isConnectorToolName } from "../core/connectors";
import {
  type ConnectorCallSnapshot,
  connectorCallSnapshot,
  type Redact,
} from "./components/shared/connector-call";
import { tryParsePartialJson } from "./components/shared/message-utils";

/** Saved beside the session's messages.json, keyed by tool call id. */
export const CONNECTOR_CALLS_FILE = "connector-calls.json";

/**
 * One session's connector call snapshots: made as each call streams and
 * completes, and saved with the session so a restore shows them as made.
 */
export interface ConnectorCalls {
  start(toolCallId: string, toolName: string): void;
  delta(toolCallId: string, argsTextDelta: string): void;
  complete(
    toolCallId: string,
    toolName: string,
    args: Record<string, unknown>,
  ): void;
  get(toolCallId: string | undefined): ConnectorCallSnapshot | undefined;
  /** Loads the session's saved snapshots, and saves new ones there from now on. */
  attach(rootPath: string): void;
  /** Forgets calls that never completed, when their run ends. */
  dropUnfinished(): void;
}

interface Streaming {
  toolName: string;
  argsText: string;
  snapshot?: ConnectorCallSnapshot;
}

export function createConnectorCalls(redact: Redact): ConnectorCalls {
  const streaming = new Map<string, Streaming>();
  const done = new Map<string, ConnectorCallSnapshot>();
  let file: string | undefined;

  const save = () => {
    if (!file || done.size === 0) return;
    try {
      const temp = `${file}.tmp`;
      writeFileSync(
        temp,
        JSON.stringify({ calls: Object.fromEntries(done) }, null, 2),
      );
      renameSync(temp, file);
    } catch (error) {
      console.error("[connector-calls] could not save:", error);
    }
  };

  return {
    start(toolCallId, toolName) {
      if (!isConnectorToolName(toolName)) return;
      streaming.set(toolCallId, { toolName, argsText: "" });
    },
    delta(toolCallId, argsTextDelta) {
      const entry = streaming.get(toolCallId);
      if (!entry) return;
      entry.argsText += argsTextDelta;
      entry.snapshot = undefined;
    },
    complete(toolCallId, toolName, args) {
      streaming.delete(toolCallId);
      if (!isConnectorToolName(toolName)) return;
      done.set(toolCallId, connectorCallSnapshot(toolName, args, redact));
      save();
    },
    get(toolCallId) {
      if (toolCallId === undefined) return undefined;
      const finished = done.get(toolCallId);
      if (finished) return finished;
      const entry = streaming.get(toolCallId);
      if (!entry) return undefined;
      entry.snapshot ??= connectorCallSnapshot(
        entry.toolName,
        tryParsePartialJson(entry.argsText) ?? {},
        redact,
        { streaming: true },
      );
      return entry.snapshot;
    },
    attach(rootPath) {
      const path = join(rootPath, CONNECTOR_CALLS_FILE);
      if (file === path) return;
      file = path;
      for (const [id, snapshot] of readSaved(path)) {
        if (!done.has(id)) done.set(id, snapshot);
      }
      save();
    },
    dropUnfinished() {
      streaming.clear();
    },
  };
}

function readSaved(path: string): [string, ConnectorCallSnapshot][] {
  if (!existsSync(path)) return [];
  try {
    const { calls } = JSON.parse(readFileSync(path, "utf8"));
    return Object.entries(calls ?? {}).filter(
      (entry): entry is [string, ConnectorCallSnapshot] => isSnapshot(entry[1]),
    );
  } catch (error) {
    console.error("[connector-calls] could not read:", error);
    return [];
  }
}

function isSnapshot(value: unknown): value is ConnectorCallSnapshot {
  if (!value || typeof value !== "object") return false;
  const { toolName, description, args } = value as Record<string, unknown>;
  return (
    typeof toolName === "string" &&
    (description === undefined || typeof description === "string") &&
    Array.isArray(args) &&
    args.every(
      (arg) =>
        Array.isArray(arg) &&
        arg.length === 2 &&
        arg.every((part) => typeof part === "string"),
    )
  );
}
