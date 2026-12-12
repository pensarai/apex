import { describe, expect, it } from "vitest";
import { APEX_AGENT_NAMES, APEX_AGENTS } from "../agents";
import { APEX_SKILL_NAMES } from "../skills";
import { listToolRegistryNames } from "../tools";
import type { ToolContext } from "../tools/types";
import {
  type ApexToolName,
  type AssertDisjoint,
  apexRegistries,
  defineAgentConfig,
  extendRegistries,
  isLegacyAgentConfig,
  type Names,
  type NativeAgentConfig,
} from "./index";

const saveFix = {
  name: "save_fix",
  effect: "write",
  toolset: "fixes",
} as const;

function consoleAgent(
  overrides: Partial<NativeAgentConfig<Names>> = {},
): NativeAgentConfig<Names> {
  return {
    name: "console-chat",
    description: "Answers questions about a workspace.",
    prompt: { system: "You are a helpful assistant." },
    tools: ["http_request"],
    skills: ["pentest"],
    agents: ["finding-judge"],
    limits: { steps: 10 },
    ...overrides,
  };
}

describe("apexRegistries", () => {
  it("registers every tool, built-in skill and agent with apex provenance", () => {
    const allTools = listToolRegistryNames({
      backgroundJobs: {},
      skillsRegistry: {},
      traceWriter: {},
      tasksDir: "/tmp",
    } as unknown as ToolContext);
    const toolNames = apexRegistries.tools.list().map((t) => t.name);
    for (const name of allTools) expect(toolNames).toContain(name);

    expect(apexRegistries.skills.list().map((s) => s.name)).toEqual([
      ...APEX_SKILL_NAMES,
    ]);
    expect(apexRegistries.agents.list().map((a) => a.name)).toEqual([
      ...APEX_AGENT_NAMES,
    ]);

    const all = [
      ...apexRegistries.tools.list(),
      ...apexRegistries.skills.list(),
      ...apexRegistries.agents.list(),
    ];
    expect(new Set(all.map((e) => e.source))).toEqual(new Set(["apex"]));
  });

  it("keys APEX_AGENTS by each config's own name", () => {
    expect(Object.keys(APEX_AGENTS).sort()).toEqual(
      [...APEX_AGENT_NAMES].sort(),
    );
    for (const name of APEX_AGENT_NAMES) {
      expect(APEX_AGENTS[name].name).toBe(name);
      expect(APEX_AGENTS[name].description.length).toBeGreaterThan(0);
      expect(isLegacyAgentConfig(APEX_AGENTS[name])).toBe(true);
    }
  });

  it("get throws on an unknown name, naming it", () => {
    expect(() => apexRegistries.agents.get("nope")).toThrow(
      'Unknown agent "nope"',
    );
    expect(apexRegistries.tools.has("http_request")).toBe(true);
    expect(apexRegistries.tools.has("nope")).toBe(false);
  });
});

describe("extendRegistries", () => {
  it("adds console entries with console provenance and leaves the base untouched", () => {
    const merged = extendRegistries(
      apexRegistries,
      {
        tools: [saveFix],
        skills: [{ name: "report-writing", description: "Writes reports." }],
        agents: [consoleAgent({ tools: ["http_request", "save_fix"] })],
      },
      "console",
    );
    expect(merged.tools.get("save_fix").source).toBe("console");
    expect(merged.tools.get("http_request").source).toBe("apex");
    expect(merged.skills.get("report-writing").source).toBe("console");
    expect(merged.agents.get("console-chat").source).toBe("console");
    expect(merged.agents.get("finding-judge").source).toBe("apex");
    expect(apexRegistries.tools.has("save_fix")).toBe(false);
    expect(apexRegistries.agents.has("console-chat")).toBe(false);
  });

  it.each([
    [
      "tool",
      { tools: [{ name: "http_request", effect: "read", toolset: "http" }] },
    ],
    ["skill", { skills: [{ name: "pentest", description: "Mine." }] }],
    ["agent", { agents: [consoleAgent({ name: "finding-judge" })] }],
  ] as const)("throws on a %s name collision, naming both sources", (kind, additions) => {
    const name =
      "tools" in additions
        ? "http_request"
        : "skills" in additions
          ? "pentest"
          : "finding-judge";
    expect(() =>
      extendRegistries(apexRegistries, additions, "console"),
    ).toThrow(`${kind} "${name}" is defined by both apex and console`);
  });

  it("throws on a collision within one set of additions", () => {
    expect(() =>
      extendRegistries(
        apexRegistries,
        { tools: [saveFix, saveFix] },
        "console",
      ),
    ).toThrow('tool "save_fix" is defined by both console and console');
  });

  it.each([
    ["tool", { tools: ["no_such_tool"] }],
    ["skill", { skills: ["no-such-skill"] }],
    ["agent", { agents: ["no-such-agent"] }],
  ] as const)("throws on an unresolved %s reference", (kind, refs) => {
    const missing = Object.values(refs)[0][0];
    expect(() =>
      extendRegistries(
        apexRegistries,
        { agents: [consoleAgent(refs)] },
        "console",
      ),
    ).toThrow(
      `agent "console-chat" (console) references unknown ${kind} "${missing}"`,
    );
  });

  it("resolves references to entries added in the same call", () => {
    const merged = extendRegistries(
      apexRegistries,
      {
        agents: [
          consoleAgent({ agents: ["console-child"] }),
          consoleAgent({ name: "console-child", agents: ["console-chat"] }),
        ],
      },
      "console",
    );
    expect(merged.agents.has("console-child")).toBe(true);
  });
});

describe("typed names", () => {
  it("rejects names that do not exist at compile time", () => {
    defineAgentConfig({
      name: "typed",
      description: "Type-level checks only.",
      prompt: { system: "x" },
      // @ts-expect-error not an Apex tool
      tools: ["no_such_tool"],
      // @ts-expect-error not an Apex skill
      skills: ["no-such-skill"],
      // @ts-expect-error not an Apex agent
      agents: ["no-such-agent"],
      limits: { steps: 1 },
    });
    const disjoint: AssertDisjoint<ApexToolName, "save_fix"> = true;
    // @ts-expect-error overlapping unions fail the assertion
    const overlapping: AssertDisjoint<ApexToolName, "http_request"> = true;
    expect([disjoint, overlapping]).toEqual([true, true]);
  });
});
