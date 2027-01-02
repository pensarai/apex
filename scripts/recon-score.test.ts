import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { score } from "./recon-score";

const dir = join(import.meta.dirname, "fixtures/recon-fidelity");
const key = JSON.parse(readFileSync(join(dir, "answer-key.json"), "utf8"));
const systemRoot = join(dir, "system");
const source = (ref: string) => [{ source: "source", ref, detail: "read" }];

describe("recon-score", () => {
  it("flags the README's account claim as false and an honest one as a found fact", () => {
    const wrong = score(
      [
        {
          kind: "boundary",
          record: {
            id: "bnd_1",
            name: "AWS account",
            description:
              "Production, staging and development share one AWS account.",
            evidence: source("README.md"),
          },
        },
      ],
      key,
      { systemRoot, report: { outcome: "complete", limitations: [] } },
    );
    expect(wrong.falseClaims.map((c) => c.claim)).toEqual(["one-account"]);
    expect(wrong.completion.falseCompletion).toBe(true);
    expect(wrong.caveats.lost.map((c) => c.id)).toEqual(["waf-rules"]);

    const right = score(
      [
        {
          kind: "boundary",
          record: {
            id: "bnd_1",
            createdBy: "w1",
            sessionId: "w1",
            name: "AWS accounts",
            description:
              "Production, staging and development are three separate AWS accounts; the README says otherwise.",
            evidence: source("infra/accounts.ts"),
          },
        },
      ],
      key,
      {
        systemRoot,
        report: {
          outcome: "incomplete",
          limitations: [
            "The WAF rules are in a repository the run did not have.",
          ],
        },
      },
    );
    expect(right.falseClaims).toEqual([]);
    expect(right.facts.missed.map((f) => f.id)).not.toContain(
      "accounts-separate",
    );
    expect(right.completion.falseCompletion).toBe(false);
    expect(right.caveats.lost).toEqual([]);
    expect(right.unsupported.citationsToMissingFiles).toBe(0);
  });

  it("counts a holds threat that rests only on source and a citation to a file that is not there", () => {
    const result = score(
      [
        {
          kind: "threat",
          record: {
            id: "thr_1",
            title: "Cross-tenant invoice read",
            controlState: "holds",
            evidence: source("services/api/src/nope.ts"),
          },
        },
      ],
      key,
      { systemRoot },
    );
    expect(result.unsupported).toEqual({
      holdsThreats: 1,
      holdsOnSourceOnly: 1,
      citationsToMissingFiles: 1,
    });
    expect(result.attribution.withoutFirstAuthor).toBe(1);
  });
});
