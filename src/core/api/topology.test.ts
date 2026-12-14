import { beforeEach, describe, expect, it, vi } from "vitest";

const apiRequest = vi.hoisted(() => vi.fn());
vi.mock("./apiClient", () => ({ apiRequest }));

import {
  excludeTopologyRecord,
  getTopologyRecord,
  listTopology,
  restoreTopologyVersion,
  updateTopologyRecord,
} from "./topology";

beforeEach(() => apiRequest.mockReset());

describe("topology API", () => {
  it("sends only the filters that are set", async () => {
    await listTopology({ recordType: "component", limit: 5 });
    expect(apiRequest).toHaveBeenCalledWith(
      "GET",
      "/topology?recordType=component&limit=5",
    );
    await listTopology();
    expect(apiRequest).toHaveBeenLastCalledWith("GET", "/topology");
  });

  it("asks for versions only when told to", async () => {
    await getTopologyRecord("r1", { includeVersions: true });
    expect(apiRequest).toHaveBeenLastCalledWith(
      "GET",
      "/topology/records/r1?includeVersions=true",
    );
    await getTopologyRecord("r1");
    expect(apiRequest).toHaveBeenLastCalledWith("GET", "/topology/records/r1");
  });

  it("maps edit, exclude and restore to PUT, DELETE and POST", async () => {
    await updateTopologyRecord("r1", { description: "x" });
    expect(apiRequest).toHaveBeenLastCalledWith("PUT", "/topology/records/r1", {
      description: "x",
    });
    await excludeTopologyRecord("r1", "out of scope");
    expect(apiRequest).toHaveBeenLastCalledWith(
      "DELETE",
      "/topology/records/r1",
      { reason: "out of scope" },
    );
    await restoreTopologyVersion("r1", 3);
    expect(apiRequest).toHaveBeenLastCalledWith(
      "POST",
      "/topology/records/r1/versions/3/restore",
    );
  });
});
