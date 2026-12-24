import { describe, expect, it } from "vitest";
import {
  contractAssignment,
  matchesVerdictContract,
  verdictContractCases,
} from "./fixtures/verdictEvidence";
import { settleObjectiveVerdict } from "./verdictEvidence";

describe("settleObjectiveVerdict contract", () => {
  it.each(
    verdictContractCases.map((c) => [c.name, c] as const),
  )("%s", (_name, c) => {
    const settlement = settleObjectiveVerdict(
      contractAssignment,
      c.claim,
      c.evidence,
    );
    expect(
      matchesVerdictContract(settlement, c.expected),
      JSON.stringify(settlement),
    ).toBe(true);
  });

  it("names every swapped field and keeps the reason short", () => {
    const settlement = settleObjectiveVerdict(
      contractAssignment,
      { verdict: "vulnerable", evidenceIds: ["f-1"] },
      [
        {
          evidenceId: "f-1",
          kind: "finding",
          binding: {
            ...contractAssignment,
            workerId: "worker-z",
            targetId: "target-billing",
            objectiveId: "objective-2",
          },
        },
      ],
    );
    expect(settlement).toMatchObject({
      state: "open",
      missing: ["workerId", "targetId", "objectiveId"],
    });
    if (settlement.state !== "open") throw new Error("expected open");
    expect(settlement.reason).toBe(
      "vulnerable is unsupported: f-1 was recorded for another workerId, targetId, objectiveId.",
    );
  });
});
