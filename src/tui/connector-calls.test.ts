import {
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { connectorToolName } from "../core/connectors";
import {
  connectorCallDetails,
  connectorCallTitle,
  unchanged,
} from "./components/shared/connector-call";
import { CONNECTOR_CALLS_FILE, createConnectorCalls } from "./connector-calls";

const tool = connectorToolName("mcp:files", "write_file")!;
const configured = (text: string) =>
  text.replaceAll("sk-configured-value", "[redacted:X-Key]");

const dirs: string[] = [];
const sessionDir = () => {
  const dir = mkdtempSync(join(tmpdir(), "connector-calls-"));
  dirs.push(dir);
  return dir;
};
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true });
});

describe("createConnectorCalls", () => {
  it("snapshots a streaming call's preview, redacted", () => {
    const calls = createConnectorCalls(configured);
    calls.start("call-1", tool);
    calls.delta("call-1", '{"path":"/out.csv","content":"key sk-configured');
    calls.delta("call-1", "-value here\\nsecond li");
    expect(calls.get("call-1")).toEqual({
      toolName: tool,
      args: [["path", '"/out.csv"']],
      preview: ["key [redacted:X-Key] here"],
    });
  });

  it("forgets a call that never completed when its run ends", () => {
    const calls = createConnectorCalls(configured);
    calls.complete("call-done", tool, { path: "/a.csv" });
    calls.start("call-cut", tool);
    calls.delta("call-cut", '{"path":"/b.csv","content":"partial');
    expect(calls.get("call-cut")).toBeDefined();
    calls.dropUnfinished();
    expect(calls.get("call-cut")).toBeUndefined();
    expect(connectorCallTitle(tool, calls.get("call-cut"))).toBe(tool);
    expect(calls.get("call-done")).toBeDefined();
  });

  it("restores a saved snapshot as made, whatever the config is now", () => {
    const dir = sessionDir();
    const before = createConnectorCalls(configured);
    before.attach(dir);
    before.complete("call-1", tool, { note: "sk-configured-value" });

    // As with --no-mcp, or once the credential has been rotated.
    const restored = createConnectorCalls(unchanged);
    restored.attach(dir);
    const snapshot = restored.get("call-1");
    expect(connectorCallDetails(tool, snapshot)).toBe(
      `${tool} note="[redacted:X-Key]"`,
    );
    expect(readFileSync(join(dir, CONNECTOR_CALLS_FILE), "utf8")).not.toContain(
      "sk-configured-value",
    );
  });

  it("saves calls made before the session had a directory", () => {
    const calls = createConnectorCalls(configured);
    calls.complete("call-1", tool, { path: "/a.csv" });
    const dir = sessionDir();
    calls.attach(dir);
    const restored = createConnectorCalls(unchanged);
    restored.attach(dir);
    expect(restored.get("call-1")?.args).toEqual([["path", '"/a.csv"']]);
  });

  it("shows only the tool name for a session saved before snapshots", () => {
    const calls = createConnectorCalls(configured);
    calls.attach(sessionDir());
    expect(calls.get("call-1")).toBeUndefined();
    expect(connectorCallTitle(tool, calls.get("call-1"))).toBe(tool);
    expect(connectorCallDetails(tool, calls.get("call-1"))).toBe(tool);
  });

  it("ignores a saved file it can't read", () => {
    const dir = sessionDir();
    writeFileSync(
      join(dir, CONNECTOR_CALLS_FILE),
      JSON.stringify({ calls: { bad: { toolName: tool, args: "raw" } } }),
    );
    const calls = createConnectorCalls(unchanged);
    calls.attach(dir);
    expect(calls.get("bad")).toBeUndefined();
  });

  it("keeps no record of other tools, so a session without MCP is unchanged", () => {
    const dir = sessionDir();
    const calls = createConnectorCalls(unchanged);
    calls.attach(dir);
    calls.start("call-1", "execute_command");
    calls.complete("call-1", "execute_command", { command: "ls" });
    expect(calls.get("call-1")).toBeUndefined();
    expect(existsSync(join(dir, CONNECTOR_CALLS_FILE))).toBe(false);
  });
});
