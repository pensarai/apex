import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { streamResponse } from "../../../ai";
import type { SessionInfo } from "../../../session";
import { readSkill } from "../../offSecAgent/tools/readSkill";
import type { ToolContext } from "../../offSecAgent/tools/types";
import { ReconWorkerAgent, reconWorkerDefinition } from "../reconWorker/agent";
import {
  GeneralizedAttackSurfaceAgent,
  generalizedAttackSurfaceDefinition,
} from "./generalizedAgent";
import { infrastructureThreatModelSkills } from "./infrastructureThreatModelSkills";

vi.mock("../../../ai", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../../ai")>()),
  streamResponse: vi.fn(() => ({ fullStream: (async function* () {})() })),
}));

const skills = [
  ["aws-threat-model", "VPC endpoints"],
  ["azure-threat-model", "Private Link"],
  ["cato-networks-threat-model", "WAN Firewall"],
  ["on-premises-threat-model", "management networks"],
] as const;

describe("infrastructure threat-modeling skills", () => {
  it("advertises evidence-based skill selection in both recon roles", () => {
    for (const definition of [
      generalizedAttackSurfaceDefinition,
      reconWorkerDefinition(),
    ]) {
      const options = {} as never;
      const prompt = definition.system?.(options, {} as never);
      expect(prompt).toContain("Load each applicable skill");
      expect(prompt).toContain("A private IP or generic service alone");
      expect(definition.activeTools(options, {} as never)).toContain(
        "read_skill",
      );
      for (const [slug] of skills) expect(prompt).toContain(slug);

      const restricted = { excludeTools: ["read_skill"] } as never;
      expect(definition.system?.(restricted, {} as never)).not.toContain(
        "<available_skills>",
      );
      expect(definition.activeTools(restricted, {} as never)).not.toContain(
        "read_skill",
      );
    }
  });

  it("exposes a working skill tool from both agent constructors", async () => {
    const root = mkdtempSync(join(tmpdir(), "recon-skill-test-"));
    try {
      const target = "https://example.test";
      const session = {
        id: "ses_recon_skills",
        rootPath: root,
        targets: [target],
        logsPath: join(root, "logs"),
        pocsPath: join(root, "pocs"),
        findingsPath: join(root, "findings"),
        scratchpadPath: join(root, "scratchpad"),
      } as SessionInfo;
      const input = {
        model: "fixture-model",
        toolProtocol: "direct",
        target,
        session,
      } as const;
      for (const agent of [
        new GeneralizedAttackSurfaceAgent(input),
        new ReconWorkerAgent({ ...input, goal: "Document boundary controls" }),
      ]) {
        void agent.streamResult;
        const options = vi.mocked(streamResponse).mock.lastCall?.[0];
        expect(options?.activeTools).toContain("read_skill");
        const result = await options?.tools?.read_skill?.execute?.(
          {
            name: "aws-threat-model",
            toolCallDescription: "Read AWS guidance",
          },
          { toolCallId: "skill", messages: [] },
        );
        expect(result).toMatchObject({
          success: true,
          name: "aws-threat-model",
        });
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it.each(skills)("loads %s with the read_skill tool", async (name, topic) => {
    const tool = readSkill({
      skillsRegistry: infrastructureThreatModelSkills,
    } as ToolContext);
    const result = await tool.execute?.(
      { name, toolCallDescription: "Read control-modeling guidance" },
      { toolCallId: "skill", messages: [] },
    );
    expect(result).toMatchObject({
      success: true,
      name,
      content: expect.stringContaining(topic),
    });
  });

  it("keeps the catalog limited to infrastructure modeling when loaded", async () => {
    await infrastructureThreatModelSkills.load({ projectRoot: process.cwd() });
    expect(
      infrastructureThreatModelSkills.list().map((entry) => entry.slug),
    ).toEqual(skills.map(([name]) => name));
  });
});
