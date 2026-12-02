import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const api = vi.hoisted(() => ({
  createTopologyRecord: vi.fn(),
  excludeTopologyRecord: vi.fn(),
  getTopologyRecord: vi.fn(),
  listTopology: vi.fn(),
  restoreTopologyVersion: vi.fn(),
  updateTopologyRecord: vi.fn(),
}));
vi.mock("../core/api", () => api);

const originalArgv = process.argv;
const originalExitCode = process.exitCode;
let directory: string;

async function run(args: string[]) {
  process.argv = ["bun", "topology.ts", ...args];
  await import("./topology");
}

beforeEach(async () => {
  vi.resetModules();
  vi.resetAllMocks();
  process.exitCode = 0;
  directory = await mkdtemp(join(tmpdir(), "topology-cli-"));
  vi.spyOn(console, "log").mockImplementation(() => {});
  vi.spyOn(console, "error").mockImplementation(() => {});
});

afterEach(async () => {
  process.argv = originalArgv;
  process.exitCode = originalExitCode;
  vi.restoreAllMocks();
  await rm(directory, { recursive: true });
});

describe("pensar topology", () => {
  it("maps show flags to the list filters, accepting --record-type", async () => {
    api.listTopology.mockResolvedValue({ records: [] });
    await run([
      "show",
      "--record-type",
      "flow",
      "--app",
      "a1",
      "--limit",
      "10",
    ]);
    expect(api.listTopology).toHaveBeenCalledWith({
      recordType: "flow",
      boundary: undefined,
      applicationId: "a1",
      cursor: undefined,
      limit: 10,
      format: undefined,
    });
  });

  it("prints the diagram for --format mermaid", async () => {
    api.listTopology.mockResolvedValue({ mermaid: "graph TD" });
    await run(["show", "--format", "mermaid"]);
    expect(console.log).toHaveBeenCalledWith("graph TD");
  });

  it("updates with an id and creates without one, from the file", async () => {
    const file = join(directory, "r.json");
    await writeFile(file, JSON.stringify({ description: "x" }));
    api.updateTopologyRecord.mockResolvedValue({});
    api.createTopologyRecord.mockResolvedValue({});
    await run(["edit", "r1", "--file", file]);
    expect(api.updateTopologyRecord).toHaveBeenCalledWith("r1", {
      description: "x",
    });
    vi.resetModules();
    await run(["edit", "--file", file]);
    expect(api.createTopologyRecord).toHaveBeenCalledWith({ description: "x" });
  });

  it("rejects a file that is not a JSON object", async () => {
    const file = join(directory, "r.json");
    await writeFile(file, "[1]");
    await run(["edit", "r1", "--file", file]);
    expect(api.updateTopologyRecord).not.toHaveBeenCalled();
    expect(process.exitCode).toBe(1);
  });

  it("requires a reason to exclude and a numeric version to restore", async () => {
    await run(["exclude", "r1"]);
    expect(api.excludeTopologyRecord).not.toHaveBeenCalled();
    expect(process.exitCode).toBe(1);
    api.excludeTopologyRecord.mockResolvedValue({});
    api.restoreTopologyVersion.mockResolvedValue({});
    vi.resetModules();
    await run(["exclude", "r1", "--reason", "retired app"]);
    expect(api.excludeTopologyRecord).toHaveBeenCalledWith("r1", "retired app");
    vi.resetModules();
    await run(["restore", "r1", "2"]);
    expect(api.restoreTopologyVersion).toHaveBeenCalledWith("r1", 2);
  });
});
