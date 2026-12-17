import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

/** When set, the next write to a descriptor stops partway, as a full disk would. */
const failing = vi.hoisted(() => ({ next: false }));
vi.mock("node:fs", async (load) => {
  const fs = await load<typeof import("node:fs")>();
  return {
    ...fs,
    writeFileSync: (target: unknown, data: unknown, ...rest: unknown[]) => {
      if (failing.next && typeof target === "number") {
        failing.next = false;
        fs.writeSync(target, String(data).slice(0, 10));
        throw Object.assign(new Error("ENOSPC: no space left on device"), {
          code: "ENOSPC",
        });
      }
      return (fs.writeFileSync as (...args: unknown[]) => void)(
        target,
        data,
        ...rest,
      );
    },
  };
});

import { restoreToolOutput, toolOutputId } from "./toolOutput";

const text = "port 22 open\n".repeat(1_000);
let logs: string;
const saved = () =>
  join(logs, "tool-output", `${toolOutputId("call_scan", text)}.txt`);

beforeEach(() => {
  logs = mkdtempSync(join(tmpdir(), "apex-restore-output-"));
});
afterEach(() => {
  failing.next = false;
  rmSync(logs, { recursive: true, force: true });
});

it("publishes nothing when a write fails partway, and the retry publishes the whole output", () => {
  failing.next = true;
  expect(() => restoreToolOutput(logs, "call_scan", text)).toThrow(/ENOSPC/);
  expect(readdirSync(join(logs, "tool-output"))).toEqual([]);

  restoreToolOutput(logs, "call_scan", text);
  expect(readFileSync(saved(), "utf8")).toBe(text);
});

it("replaces a partial file left under the output's name", async () => {
  const { mkdirSync, writeFileSync } = await import("node:fs");
  mkdirSync(join(logs, "tool-output"));
  writeFileSync(saved(), text.slice(0, 100));

  restoreToolOutput(logs, "call_scan", text);
  expect(readFileSync(saved(), "utf8")).toBe(text);
  expect(readdirSync(join(logs, "tool-output"))).toHaveLength(1);
});

it("refuses to replace something under the output's name that is not an ordinary file", async () => {
  const { mkdirSync, symlinkSync, writeFileSync } = await import("node:fs");
  mkdirSync(join(logs, "tool-output"));
  const elsewhere = join(logs, "elsewhere.txt");
  writeFileSync(elsewhere, "not ours");
  symlinkSync(elsewhere, saved());

  expect(() => restoreToolOutput(logs, "call_scan", text)).toThrow(
    /not an ordinary file/,
  );
  expect(readFileSync(elsewhere, "utf8")).toBe("not ours");
});

it("keeps a file that already holds the output", () => {
  restoreToolOutput(logs, "call_scan", text);
  restoreToolOutput(logs, "call_scan", text);
  expect(readFileSync(saved(), "utf8")).toBe(text);
});
