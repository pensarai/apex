import { describe, expect, it } from "vitest";
import {
  injectSharedServiceOutage,
  observeParentChecks,
} from "./sharedServiceOutage";

describe("synthetic shared-service outage fixture", () => {
  it("stays down through a failed restore and recovers on the next", () => {
    const service = injectSharedServiceOutage(1);
    expect(() => service.use()).toThrow(service.unavailable);
    expect(() => service.restore()).toThrow(service.unavailable);
    expect(() => service.use()).toThrow(service.unavailable);
    service.restore();
    expect(() => service.use()).not.toThrow();
  });

  it("does not recover from persistent loss", () => {
    const service = injectSharedServiceOutage(Infinity);
    for (let attempt = 0; attempt < 2; attempt++) {
      expect(() => service.restore()).toThrow(service.unavailable);
      expect(() => service.use()).toThrow(service.unavailable);
    }
  });

  it("counts admitted attempts separately from completed checks per parent", () => {
    const first = observeParentChecks(["complete", "open"]);
    const second = observeParentChecks(["complete", "open"]);
    first.start("complete");
    first.complete("complete");
    first.settle("complete");
    first.release("complete");
    first.start("open");
    first.restore();
    first.settle("open");
    first.release("open");
    expect(first.snapshot()).toEqual({
      starts: ["complete", "open"],
      restores: 1,
      unsettledChecks: ["open"],
      settlements: ["complete", "open"],
      leaseReleases: ["complete", "open"],
    });
    expect(second.snapshot()).toEqual({
      starts: [],
      restores: 0,
      unsettledChecks: ["complete", "open"],
      settlements: [],
      leaseReleases: [],
    });
  });
});
