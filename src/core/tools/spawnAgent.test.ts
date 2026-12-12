import { asSchema } from "ai";
import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { AgentEventBus } from "../eventBus";
import type { SpawnOptions } from "../harness/subagentSpawner";
import { childDeadlineResult } from "../harness/subagentSpawner";
import type { AnyAgentConfig } from "../registry/agentConfig";
import { listToolRegistryNames } from "./index";
import { spawnAgent } from "./spawnAgent";
import type { ToolContext } from "./types";

const worker: AnyAgentConfig = {
  name: "worker",
  description: "Tests one objective against one target.",
  prompt: { system: "You test one objective." },
  input: z.object({ target: z.string(), context: z.string().optional() }),
  tools: [],
  skills: [],
  limits: { steps: 5 },
  hooks: { target: (input) => (input as { target: string }).target },
};

const reviewer: AnyAgentConfig = {
  name: "reviewer",
  description: "Reviews a write-up.",
  prompt: { system: "You review." },
  tools: [],
  skills: [],
  limits: { steps: 5 },
};

function fixture(spawnResult: unknown = { verdict: "done" }) {
  const spawn = vi.fn(async (opts: SpawnOptions<unknown>) => {
    opts.onSpawned?.("ses_child");
    const bus = new AgentEventBus();
    opts.beforeConsume?.(bus);
    bus.emit("text-delta", {
      text: "Checked the login form.",
      subagentId: "ses_child",
    });
    bus.emit("text-delta", {
      text: "grandchild noise",
      subagentId: "ses_other",
    });
    return spawnResult;
  });
  const ctx = {
    model: "test-model",
    session: {
      id: "parent",
      rootPath: "/unused",
      targets: ["https://app.example.test"],
    },
    spawnableAgents: [worker, reviewer],
    subagentSpawner: { spawn },
  } as unknown as ToolContext;
  const tool = spawnAgent(ctx);
  const execute = tool.execute;
  if (!execute) throw new Error("spawn_agent must have an executor");
  const run = (
    args: {
      agent: string;
      task: string;
      input?: Record<string, unknown>;
    },
    abortSignal?: AbortSignal,
  ) =>
    execute(
      { name: "Login check", ...args, toolCallDescription: "Spawn" },
      { toolCallId: "call-1", messages: [], abortSignal },
    );
  return { tool, run, spawn };
}

describe("spawn_agent", () => {
  it("only accepts agents from the caller's list", () => {
    const { tool } = fixture();
    const schema = tool.inputSchema as z.ZodType;
    const call = { name: "n", task: "t", toolCallDescription: "d" };
    expect(schema.safeParse({ ...call, agent: "worker" }).success).toBe(true);
    expect(schema.safeParse({ ...call, agent: "patching-agent" }).success).toBe(
      false,
    );
  });

  it("requires a label for the child's UI card", () => {
    const { tool } = fixture();
    const schema = tool.inputSchema as z.ZodType;
    expect(
      schema.safeParse({ agent: "worker", task: "t", toolCallDescription: "d" })
        .success,
    ).toBe(false);
  });

  it("is offered only when the caller lists agents", () => {
    const base = { session: { rootPath: "/unused" } } as unknown as ToolContext;
    expect(listToolRegistryNames(base)).not.toContain("spawn_agent");
    expect(
      listToolRegistryNames({ ...base, spawnableAgents: [] }),
    ).not.toContain("spawn_agent");
    expect(
      listToolRegistryNames({ ...base, spawnableAgents: [worker] }),
    ).toContain("spawn_agent");
  });

  it("describes each agent and its input to the model", () => {
    const { tool } = fixture();
    expect(tool.description).toContain("- worker: Tests one objective");
    expect(tool.description).toContain('"target"');
    expect(tool.description).toContain(
      "- reviewer: Reviews a write-up. Takes no input.",
    );
  });

  it("shows the model the spawnable agent's input fields, not an empty object", async () => {
    const { tool } = fixture();
    const json = (await asSchema(tool.inputSchema).jsonSchema) as {
      required?: string[];
      properties: Record<string, { properties?: Record<string, unknown> }>;
    };
    expect(Object.keys(json.properties.input?.properties ?? {})).toEqual([
      "target",
      "context",
    ]);
    expect(json.required).not.toContain("input");
  });

  it("passes the selected agent's input through unchanged when another agent's schema also matches", async () => {
    const greeter: AnyAgentConfig = {
      ...reviewer,
      name: "greeter",
      input: z.object({ locale: z.string().optional() }),
    };
    const translator: AnyAgentConfig = {
      ...reviewer,
      name: "translator",
      input: z.object({ text: z.string() }),
    };
    const spawn = vi.fn(async () => "translated");
    const tool = spawnAgent({
      model: "test-model",
      session: { id: "parent", rootPath: "/unused", targets: [] },
      spawnableAgents: [greeter, translator],
      subagentSpawner: { spawn },
    } as unknown as ToolContext);
    const parsed = await asSchema(tool.inputSchema).validate?.({
      agent: "translator",
      name: "Translate greeting",
      task: "Translate it.",
      input: { text: "Hello" },
      toolCallDescription: "Translate",
    });
    if (!parsed?.success) throw new Error("spawn_agent rejected valid input");
    expect(parsed.value).toMatchObject({ input: { text: "Hello" } });
    await tool.execute?.(parsed.value, { toolCallId: "call-1", messages: [] });
    expect(spawn).toHaveBeenCalledWith(
      expect.objectContaining({
        spec: {
          type: "agent",
          agent: "translator",
          task: "Translate it.",
          input: { text: "Hello" },
        },
      }),
    );
  });

  it("builds when an agent's input has fields with no JSON Schema form", async () => {
    const triager: AnyAgentConfig = {
      ...reviewer,
      name: "triager",
      input: z.object({
        alert: z.string(),
        search: z.custom<() => void>((value) => typeof value === "function"),
      }),
    };
    const tool = spawnAgent({
      session: { id: "parent", rootPath: "/unused", targets: [] },
      spawnableAgents: [triager],
    } as unknown as ToolContext);
    expect(tool.description).toContain('"alert"');
    const json = (await asSchema(tool.inputSchema).jsonSchema) as {
      properties: Record<string, { properties?: Record<string, unknown> }>;
    };
    expect(Object.keys(json.properties.input?.properties ?? {})).toEqual([
      "alert",
      "search",
    ]);
  });

  it("omits input when no spawnable agent takes any", async () => {
    const tool = spawnAgent({
      spawnableAgents: [reviewer],
    } as unknown as ToolContext);
    const json = (await asSchema(tool.inputSchema).jsonSchema) as {
      properties: Record<string, unknown>;
    };
    expect(json.properties).not.toHaveProperty("input");
  });

  it("rejects input that does not match the child's schema without spawning", async () => {
    const { run, spawn } = fixture();
    const result = await run({
      agent: "worker",
      task: "Test login",
      input: { context: "x" },
    });
    expect(result).toMatchObject({ success: false, agent: "worker" });
    expect((result as { error: string }).error).toContain(
      'Invalid input for agent "worker"',
    );
    expect(spawn).not.toHaveBeenCalled();

    expect(
      await run({ agent: "reviewer", task: "Review", input: { extra: true } }),
    ).toMatchObject({
      success: false,
      error: 'Agent "reviewer" takes no input',
    });
    expect(spawn).not.toHaveBeenCalled();
  });

  it("rejects a child target outside the parent's scope", async () => {
    const { run, spawn } = fixture();
    const result = await run({
      agent: "worker",
      task: "Test login",
      input: { target: "https://outside.example.test" },
    });
    expect(result).toMatchObject({ success: false });
    expect(spawn).not.toHaveBeenCalled();
  });

  it("stops the child when the call's own signal aborts", async () => {
    const call = new AbortController();
    const { run, spawn } = fixture();
    await run(
      {
        agent: "worker",
        task: "t",
        input: { target: "https://app.example.test" },
      },
      call.signal,
    );
    const signal = spawn.mock.calls[0]?.[0].runtime.abortSignal;
    expect(signal?.aborted).toBe(false);
    call.abort();
    expect(signal?.aborted).toBe(true);
  });

  it("spawns by name and returns the child's id, output and result", async () => {
    const { run, spawn } = fixture();
    const result = await run({
      agent: "worker",
      task: "Test login",
      input: { target: "https://app.example.test/login" },
    });
    expect(spawn).toHaveBeenCalledWith(
      expect.objectContaining({
        spec: {
          type: "agent",
          agent: "worker",
          task: "Test login",
          input: { target: "https://app.example.test/login" },
        },
        parentToolCallId: "call-1",
        subagentName: "Login check",
      }),
    );
    expect(result).toEqual({
      success: true,
      agent: "worker",
      subagentId: "ses_child",
      output: "Checked the login form.",
      result: { verdict: "done" },
    });
  });

  it("passes a stop for time through with its message", async () => {
    const stopped = childDeadlineResult({
      agent: "worker",
      deadline: { timeMinutes: 30, onDeadline: "wrap-up" },
      graceMs: 300_000,
      cancelledToolCalls: 0,
      output: "Partial notes",
    });
    const { run } = fixture(stopped);
    const result = await run({
      agent: "worker",
      task: "Test login",
      input: { target: "https://app.example.test/login" },
    });
    expect(result).toMatchObject({
      success: false,
      subagentId: "ses_child",
      status: "stopped-for-time",
      output: "Partial notes",
    });
    expect((result as { message: string }).message).toContain(
      "stopped at its time budget of 30 minutes",
    );
  });
});
