import { describe, expect, it, vi } from "vitest";
import {
  legacyPatchingAgentConfig,
  patchingAgentConfig,
} from "../agents/patching-agent/config";
import { AgentEventBus } from "../eventBus";

const createAgent = vi.hoisted(() =>
  vi.fn(() => ({ consume: vi.fn(async () => ({ success: true })) })),
);
vi.mock("../harness/agentRunner", () => ({
  createAgentFromConfig: createAgent,
}));

import type { PatchingAgentInput } from "./patching";
import { runPatchingAgent } from "./patching";

describe("public patching admission contract", () => {
  it.each([
    undefined,
    0,
    1,
  ] as const)("preserves contract %s when continuing a saved patch", async (taskToolsVersion) => {
    const input = {
      session: { config: { taskToolsVersion, taskDriven: true } },
      messages: [
        {
          role: "assistant",
          content: "The edit is complete; verification is pending.",
        },
      ],
      eventBus: new AgentEventBus(),
    } as PatchingAgentInput;
    await runPatchingAgent(input);
    expect(createAgent).toHaveBeenLastCalledWith(
      taskToolsVersion === 1 ? patchingAgentConfig : legacyPatchingAgentConfig,
      input,
      input,
    );
  });
  it("uses modern tools for a newly admitted session", async () => {
    const input = {
      session: { config: { taskToolsVersion: 1 } },
      eventBus: new AgentEventBus(),
    } as PatchingAgentInput;
    await runPatchingAgent(input);
    expect(createAgent).toHaveBeenLastCalledWith(
      patchingAgentConfig,
      input,
      input,
    );
  });
});
