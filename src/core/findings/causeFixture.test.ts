import { afterEach, describe, expect, it, vi } from "vitest";
import { generateObjectResponse } from "../ai";
import { ApexFindingObject, type Finding } from "../harness/types";
import fixture from "./fixtures/causes-v1.json";
import { FindingsRegistry } from "./registry";

vi.mock("../ai", () => ({
  generateObjectResponse: vi.fn(),
}));

const mockedGenerate = vi.mocked(generateObjectResponse);

type ObservationId = keyof typeof fixture.observations;

function observation(id: string): Finding {
  return ApexFindingObject.parse(
    fixture.observations[id as ObservationId].finding,
  );
}

const causeOf = (id: string) => fixture.observations[id as ObservationId].cause;

async function accepted(ids: readonly string[]): Promise<string[]> {
  const registry = new FindingsRegistry();
  const kept: string[] = [];
  for (const id of ids) {
    if (!(await registry.register(observation(id))).duplicate) kept.push(id);
  }
  return kept;
}

describe("cause fixture v1", () => {
  it.each(fixture.scenarios)("$name", async ({ runs }) => {
    for (const run of runs) {
      const handOff: string[] = [];
      const reversed: string[] = [];
      for (const worker of run.workers) {
        handOff.push(...(await accepted(worker)));
        reversed.push(...(await accepted([...worker].reverse())));
      }
      expect(handOff).toEqual(run.handOff);
      expect(new Set(reversed.map(causeOf))).toEqual(
        new Set(run.handOff.map(causeOf)),
      );
      expect(reversed).toHaveLength(run.handOff.length);
    }
  });

  it("treats a replayed observation as a duplicate of the original", async () => {
    const registry = new FindingsRegistry();
    await registry.register(observation("order-lookup"));
    expect(await registry.register(observation("order-lookup"))).toMatchObject({
      duplicate: true,
      matchType: "exact",
    });
  });

  it("keeps a shared title on two targets apart", async () => {
    const registry = new FindingsRegistry();
    await registry.register(observation("csp-root"));
    const elsewhere = { ...observation("csp-orders"), targetId: "admin-api" };
    expect(registry.isDuplicate(elsewhere).duplicate).toBe(false);
    expect(registry.isDuplicate(observation("csp-orders")).duplicate).toBe(
      true,
    );
  });
});

describe("semantic candidate window", () => {
  afterEach(() => mockedGenerate.mockReset());

  const filler = (i: number) =>
    ({
      ...observation("csp-root"),
      title: `Unrelated synthetic weakness ${i}`,
      endpoint: `https://shop.example.test/misc/${i}`,
      description: `Synthetic filler ${i}.`,
    }) satisfies Finding;
  const related = {
    ...observation("order-lookup"),
    title: "IDOR on account order history",
    endpoint: "https://shop.example.test/api/orders/history",
  };
  const incoming = {
    ...observation("order-lookup"),
    title: "IDOR lets a viewer export order history",
    endpoint: "https://shop.example.test/api/orders/history/export",
  };

  function shown(prompt: string): string[] {
    return [...prompt.matchAll(/^\d+\. \[[A-Z]+\] "(.+)"/gm)].map(
      ([, title]) => title as string,
    );
  }

  const registryWith = (findings: Finding[]) =>
    FindingsRegistry.fromFindings(findings, { model: "test-model" });

  it.each([
    [23, 0],
    [23, 23],
    [24, 0],
    [24, 24],
    [25, 0],
    [25, 24],
    [25, 25],
    [26, 0],
    [26, 25],
    [26, 26],
  ])("shows a related finding among %i unrelated ones at position %i", async (fillers, position) => {
    const findings = Array.from({ length: fillers }, (_, i) => filler(i));
    findings.splice(position, 0, related);
    mockedGenerate.mockImplementation(async ({ prompt }) => ({
      isDuplicate: true,
      matchedIndex:
        shown(prompt as string).indexOf(related.title) + 1 || undefined,
      reasoning: "Same order ownership check",
    }));

    const result = await registryWith(findings).register(incoming);

    expect(result).toMatchObject({
      duplicate: true,
      matchedFinding: related,
      candidates: {
        registered: fillers + 1,
        shown: expect.arrayContaining([related]),
      },
    });
    expect(result.candidates?.shown).toHaveLength(Math.min(25, fillers + 1));
  });

  it.each([
    25, 26, 40,
  ])("never lets a hidden finding suppress a new claim with %i registered", async (registered) => {
    const findings = Array.from({ length: registered }, (_, i) => filler(i));
    mockedGenerate.mockResolvedValue({
      isDuplicate: true,
      matchedIndex: 26,
      reasoning: "Refers to an entry that was not shown",
    });
    const registry = registryWith(findings);

    const result = await registry.register(incoming);

    expect(result.duplicate).toBe(false);
    expect(result.candidates?.registered).toBe(registered);
    expect(result.candidates?.shown).toHaveLength(25);
    expect(registry.size).toBe(registered + 1);
  });

  it("numbers only the shown candidates, so an index never names a hidden one", async () => {
    const findings = Array.from({ length: 30 }, (_, i) => filler(i));
    mockedGenerate.mockResolvedValue({
      isDuplicate: true,
      matchedIndex: 1,
      reasoning: "First shown",
    });

    const result = await registryWith(findings).register(incoming);

    const prompt = mockedGenerate.mock.calls[0]?.[0].prompt as string;
    expect(shown(prompt)).toHaveLength(25);
    expect(prompt).toContain("30 total, showing the 25 most related");
    expect(result.matchedFinding).toBe(result.candidates?.shown[0]);
  });
});
