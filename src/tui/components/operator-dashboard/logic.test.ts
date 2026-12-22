import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { InProcessInbox } from "../../../core/harness/inProcessInbox";
import type { OperatorSessionState } from "../../../core/operator";
import { sessions } from "../../../core/session";
import * as storage from "../../../core/storage";
import type { AutocompleteOption } from "../shared";
import {
  buildOperatorSystemPrompt,
  type DashboardStatus,
  filterOperatorAutocomplete,
  getOperatorResumeAction,
  resolveAbortAction,
  resolveInputFocused,
  resolveKeyboardShortcut,
  resolveOperatorAgentMode,
  resolveOperatorDefaultV2Mode,
  resolveSubmit,
  routeCommand,
  sendNow,
  shouldHandleQueuedMessageKey,
  stopSubagent,
  unreadSendNow,
} from "./logic";

// ---------------------------------------------------------------------------
// Shared fixtures
// ---------------------------------------------------------------------------

const allOptions: AutocompleteOption[] = [
  { value: "/scan", label: "/scan", description: "Run a scan" },
  { value: "/pentest", label: "/pentest", description: "Run a pentest" },
  { value: "/help", label: "/help", description: "Show help" },
  { value: "/models", label: "/models", description: "Switch model" },
  { value: "/effort", label: "/effort", description: "Adjust model effort" },
  { value: "/skills", label: "/skills", description: "View skills" },
];

// ---------------------------------------------------------------------------
// filterOperatorAutocomplete
// ---------------------------------------------------------------------------

describe("filterOperatorAutocomplete", () => {
  it("includes allowed commands (/models, /effort, /skills)", () => {
    const result = filterOperatorAutocomplete(allOptions);
    const values = result.map((o) => o.value);
    expect(values).toContain("/models");
    expect(values).toContain("/effort");
    expect(values).toContain("/skills");
  });

  it("excludes commands that are not in the allowed set", () => {
    const result = filterOperatorAutocomplete(allOptions);
    const values = result.map((o) => o.value);
    expect(values).not.toContain("/scan");
  });

  it("returns only allowed commands", () => {
    const result = filterOperatorAutocomplete(allOptions);
    expect(result).toHaveLength(5);
  });

  it("preserves description on allowed commands", () => {
    const result = filterOperatorAutocomplete(allOptions);
    const modelsOpt = result.find((o) => o.value === "/models");
    expect(modelsOpt?.description).toBe("Switch model");
  });

  it("returns empty for empty input", () => {
    expect(filterOperatorAutocomplete([])).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// Operator agent mode
// ---------------------------------------------------------------------------

describe("getOperatorResumeAction", () => {
  const settings = {
    initialMode: "auto" as const,
    requireApproval: false,
    enableSuggestions: true,
  };
  const session = {
    rootPath: "/session",
    config: { operatorSettings: settings },
  };

  it("resumes only an active goal on a supported workflow", () => {
    expect(getOperatorResumeAction({ status: "active" }, session)).toBe(
      "continue-goal",
    );
    expect(getOperatorResumeAction(null, session)).toBe("wait");
    expect(getOperatorResumeAction({ status: "complete" }, session)).toBe(
      "wait",
    );
  });

  it.each([
    [
      "Strike",
      {
        mode: "operator",
        operatorSettings: {
          ...settings,
          strikeMode: true,
          findingPolicy: "external",
        },
      },
      false,
    ],
    [
      "Lance",
      { mode: "operator", operatorSettings: { ...settings, lanceMode: true } },
      true,
    ],
    [
      "SDK Lance with existing operator settings",
      { mode: "operator", operatorSettings: settings },
      true,
    ],
    ["headless Lance", {}, true],
  ] as const)("resumes new goals after adopting a saved %s session", async (_name, config, hasResult) => {
    const dir = mkdtempSync(join(tmpdir(), "operator-adopt-"));
    vi.stubEnv("PENSAR_DATA_DIR", dir);
    try {
      const id = "saved-operator";
      const rootPath = join(dir, "sessions", id);
      await storage.write(["sessions", id, "session"], {
        id,
        rootPath,
        time: { created: 0, updated: 0 },
        config,
      });
      if (hasResult) writeFileSync(join(rootPath, "lance-result.json"), "{}");
      expect(
        getOperatorResumeAction({ status: "active" }, await sessions.get(id)),
      ).toBe("retired-workflow");
      await sessions.adoptOperatorWorkflow(id);
      const reopened = await sessions.get(id);
      expect(reopened.config?.mode).toBe("operator");
      expect(reopened.config?.operatorSettings?.workflow).toBe("standard");
      expect(reopened.config?.operatorSettings?.findingPolicy).toBe("native");
      expect(reopened.config?.operatorSettings).not.toHaveProperty(
        "strikeMode",
      );
      expect(reopened.config?.operatorSettings).not.toHaveProperty("lanceMode");
      expect(getOperatorResumeAction({ status: "active" }, reopened)).toBe(
        "continue-goal",
      );
      if (hasResult)
        expect(existsSync(join(rootPath, "lance-result.json"))).toBe(true);
    } finally {
      vi.unstubAllEnvs();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it.each([
    { ...settings, strikeMode: true },
    { ...settings, lanceMode: true },
  ])("waits for input when restoring a retired workflow", (legacySettings) => {
    const legacy = { ...session, config: { operatorSettings: legacySettings } };
    expect(getOperatorResumeAction({ status: "active" }, legacy)).toBe(
      "retired-workflow",
    );
    expect(getOperatorResumeAction(null, legacy)).toBe("retired-workflow");
  });

  it("recognizes a Lance result in sessions that predate the saved mode setting", () => {
    const rootPath = mkdtempSync(join(tmpdir(), "operator-resume-"));
    try {
      writeFileSync(join(rootPath, "lance-result.json"), "{}");
      expect(getOperatorResumeAction({ status: "active" }, { rootPath })).toBe(
        "retired-workflow",
      );
    } finally {
      rmSync(rootPath, { recursive: true, force: true });
    }
  });
});

describe("resolveOperatorAgentMode", () => {
  it("uses the standard agent for manual and automatic sessions", () => {
    expect(resolveOperatorAgentMode("manual")).toBe("default");
    expect(resolveOperatorAgentMode("auto")).toBe("default");
  });

  it("uses the plan agent in plan mode", () => {
    expect(resolveOperatorAgentMode("plan")).toBe("plan");
  });
});

// ---------------------------------------------------------------------------
// Queue navigation
// ---------------------------------------------------------------------------

describe("shouldHandleQueuedMessageKey", () => {
  it("leaves queue navigation to the dashboard only when no dialog owns the keyboard", () => {
    expect(shouldHandleQueuedMessageKey("running", 2, "", false)).toBe(true);
    expect(shouldHandleQueuedMessageKey("running", 2, "", true)).toBe(false);
    expect(shouldHandleQueuedMessageKey("running", 2, " /models ", false)).toBe(
      false,
    );
  });
});

// ---------------------------------------------------------------------------
// resolveSubmit
// ---------------------------------------------------------------------------

describe("resolveSubmit", () => {
  it("returns 'run' with trimmed prompt for valid input when idle", () => {
    const result = resolveSubmit("  hello world  ", "idle", false);
    expect(result).toEqual({
      action: "run",
      prompt: "hello world",
      denyPending: false,
    });
  });

  it("returns 'empty' for whitespace-only input", () => {
    const result = resolveSubmit("   ", "idle", false);
    expect(result).toEqual({ action: "empty", denyPending: false });
  });

  it("returns 'blocked' when status is running", () => {
    const result = resolveSubmit("hello", "running", false);
    expect(result.action).toBe("blocked");
  });

  it("allows submit when status is waiting", () => {
    const result = resolveSubmit("redirect", "waiting", true);
    expect(result.action).toBe("run");
    expect(result.prompt).toBe("redirect");
  });

  it("sets denyPending when there are pending approvals", () => {
    const result = resolveSubmit("redirect", "waiting", true);
    expect(result.denyPending).toBe(true);
  });

  it("does not set denyPending when no pending approvals", () => {
    const result = resolveSubmit("hello", "idle", false);
    expect(result.denyPending).toBe(false);
  });

  it("sets denyPending even when blocked", () => {
    const result = resolveSubmit("hello", "running", true);
    expect(result.denyPending).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// routeCommand
// ---------------------------------------------------------------------------

describe("routeCommand", () => {
  const noSkill = () => null;

  it("routes /models to show-models", () => {
    expect(routeCommand("/models", noSkill)).toEqual({ type: "show-models" });
  });

  it("routes /model (singular) to show-models", () => {
    expect(routeCommand("/model", noSkill)).toEqual({ type: "show-models" });
  });

  it("routes /MODELS (case-insensitive) to show-models", () => {
    expect(routeCommand("/MODELS", noSkill)).toEqual({ type: "show-models" });
  });

  it.each([
    "/effort",
    "/EFFORT",
  ])("routes %s to the picker before resolving skills", (command) => {
    const resolveSkill = vi.fn(() => "An effort skill");
    expect(routeCommand(command, resolveSkill)).toEqual({
      type: "show-models",
    });
    expect(resolveSkill).not.toHaveBeenCalled();
  });

  it("routes a skill command to run-skill with slug", () => {
    const resolveSkill = (cmd: string) =>
      cmd === "/sql-injection" ? "Perform SQL injection testing" : null;
    const result = routeCommand("/sql-injection", resolveSkill);
    expect(result).toEqual({
      type: "run-skill",
      slug: "sql-injection",
      autopilot: false,
    });
  });

  it("detects --autopilot flag on skill commands", () => {
    const resolveSkill = (cmd: string) =>
      cmd === "/sql-injection" ? "SQL injection" : null;
    const result = routeCommand("/sql-injection --autopilot", resolveSkill);
    expect(result).toEqual({
      type: "run-skill",
      slug: "sql-injection",
      autopilot: true,
    });
  });

  it("strips --autopilot before resolving skill", () => {
    const resolveSkill = vi.fn().mockReturnValue("content");
    routeCommand("/my-skill --autopilot", resolveSkill);
    expect(resolveSkill).toHaveBeenCalledWith("/my-skill");
  });

  it.each([
    ["/goal", { kind: "status" }],
    ["/goal clear", { kind: "clear" }],
    ["/goal make tests pass", { kind: "set", objective: "make tests pass" }],
    [
      "/goal make tests pass --rounds 5",
      { kind: "set", objective: "make tests pass", maxRounds: 5 },
    ],
    ["/goal --rounds 5", { kind: "invalid", reason: "expected an objective" }],
    [
      "/goal fix it --rounds",
      { kind: "invalid", reason: "--rounds expects a whole number" },
    ],
    [
      "/goal fix it --rounds x",
      { kind: "invalid", reason: "--rounds expects a whole number" },
    ],
  ])("routes %s to a goal op", (command, op) => {
    expect(routeCommand(command, noSkill)).toEqual({ type: "goal", op });
  });

  it("routes /plan to show-plan", () => {
    expect(routeCommand("/plan", noSkill)).toEqual({ type: "show-plan" });
  });

  it("routes /plan with args to show-plan", () => {
    expect(routeCommand("/plan open", noSkill)).toEqual({ type: "show-plan" });
  });

  it("falls back to execute-command for unknown commands", () => {
    const result = routeCommand("/unknown-cmd", noSkill);
    expect(result).toEqual({
      type: "execute-command",
      command: "/unknown-cmd",
    });
  });

  it("routes /threat-model to run-skill when skill is registered", () => {
    const resolveSkill = (cmd: string) =>
      cmd === "/threat-model"
        ? "Generate application-centric threat model"
        : null;
    const result = routeCommand("/threat-model", resolveSkill);
    expect(result).toEqual({
      type: "run-skill",
      slug: "threat-model",
      autopilot: false,
    });
  });

  it("routes /threat-model --autopilot with autopilot flag", () => {
    const resolveSkill = (cmd: string) =>
      cmd === "/threat-model"
        ? "Generate application-centric threat model"
        : null;
    const result = routeCommand("/threat-model --autopilot", resolveSkill);
    expect(result).toEqual({
      type: "run-skill",
      slug: "threat-model",
      autopilot: true,
    });
  });

  it("falls back to execute-command for /threat-model when skill is not registered", () => {
    const result = routeCommand("/threat-model", noSkill);
    expect(result).toEqual({
      type: "execute-command",
      command: "/threat-model",
    });
  });
});

// ---------------------------------------------------------------------------
// resolveKeyboardShortcut
// ---------------------------------------------------------------------------

describe("resolveKeyboardShortcut", () => {
  const idle: DashboardStatus = "idle";
  const running: DashboardStatus = "running";
  const waiting: DashboardStatus = "waiting";

  it("returns skip when dialog is open", () => {
    expect(
      resolveKeyboardShortcut(
        { name: "c", ctrl: true },
        running,
        "",
        true,
        true,
      ),
    ).toEqual({ type: "skip" });
  });

  it("passes through Cmd+C (terminal copy)", () => {
    expect(
      resolveKeyboardShortcut(
        { name: "c", meta: true },
        running,
        "text",
        false,
        false,
      ),
    ).toEqual({ type: "skip" });
  });

  it("passes through Super+C (terminal copy)", () => {
    expect(
      resolveKeyboardShortcut(
        { name: "c", super: true },
        running,
        "text",
        false,
        false,
      ),
    ).toEqual({ type: "skip" });
  });

  describe("Ctrl+C", () => {
    it("returns ctrl-c-abort when running", () => {
      expect(
        resolveKeyboardShortcut(
          { name: "c", ctrl: true },
          running,
          "",
          false,
          false,
        ),
      ).toEqual({ type: "ctrl-c-abort" });
    });

    it("returns ctrl-c-abort when waiting", () => {
      expect(
        resolveKeyboardShortcut(
          { name: "c", ctrl: true },
          waiting,
          "",
          false,
          false,
        ),
      ).toEqual({ type: "ctrl-c-abort" });
    });

    it("returns ctrl-c-clear when idle with input", () => {
      expect(
        resolveKeyboardShortcut(
          { name: "c", ctrl: true },
          idle,
          "text",
          false,
          false,
        ),
      ).toEqual({ type: "ctrl-c-clear" });
    });

    it("returns skip when idle with empty input", () => {
      expect(
        resolveKeyboardShortcut(
          { name: "c", ctrl: true },
          idle,
          "",
          false,
          false,
        ),
      ).toEqual({ type: "skip" });
    });

    it("returns skip when idle with whitespace-only input", () => {
      expect(
        resolveKeyboardShortcut(
          { name: "c", ctrl: true },
          idle,
          "   ",
          false,
          false,
        ),
      ).toEqual({ type: "skip" });
    });
  });

  describe("Escape", () => {
    it("returns escape when idle", () => {
      expect(
        resolveKeyboardShortcut({ name: "escape" }, idle, "", false, false),
      ).toEqual({ type: "escape" });
    });

    it("returns skip when running", () => {
      expect(
        resolveKeyboardShortcut({ name: "escape" }, running, "", false, false),
      ).toEqual({ type: "skip" });
    });

    it("returns skip when waiting", () => {
      expect(
        resolveKeyboardShortcut({ name: "escape" }, waiting, "", false, false),
      ).toEqual({ type: "skip" });
    });
  });

  it("Ctrl+V returns toggle-verbose", () => {
    expect(
      resolveKeyboardShortcut(
        { name: "v", ctrl: true },
        idle,
        "",
        false,
        false,
      ),
    ).toEqual({ type: "toggle-verbose" });
  });

  it("Ctrl+L returns toggle-expanded-logs", () => {
    expect(
      resolveKeyboardShortcut(
        { name: "l", ctrl: true },
        idle,
        "",
        false,
        false,
      ),
    ).toEqual({ type: "toggle-expanded-logs" });
  });

  it("Shift+Tab returns cycle-mode", () => {
    expect(
      resolveKeyboardShortcut(
        { name: "tab", shift: true },
        idle,
        "",
        false,
        false,
      ),
    ).toEqual({ type: "cycle-mode" });
  });

  it("Option+Shift+Tab also returns cycle-mode", () => {
    expect(
      resolveKeyboardShortcut(
        { name: "tab", shift: true, meta: true },
        idle,
        "",
        false,
        false,
      ),
    ).toEqual({ type: "cycle-mode" });
  });

  describe("Approval shortcuts", () => {
    it("Y approves when waiting with pending approvals", () => {
      expect(
        resolveKeyboardShortcut({ name: "y" }, waiting, "", true, false),
      ).toEqual({ type: "approve" });
    });

    it("Y (raw) approves when waiting with pending approvals", () => {
      expect(
        resolveKeyboardShortcut(
          { name: "Y", raw: "Y" },
          waiting,
          "",
          true,
          false,
        ),
      ).toEqual({ type: "approve" });
    });

    it("Y does nothing when not waiting", () => {
      expect(
        resolveKeyboardShortcut({ name: "y" }, idle, "", true, false),
      ).toEqual({ type: "skip" });
    });

    it("Y does nothing when no pending approvals", () => {
      expect(
        resolveKeyboardShortcut({ name: "y" }, waiting, "", false, false),
      ).toEqual({ type: "skip" });
    });

    it("A auto-approves when waiting with pending approvals", () => {
      expect(
        resolveKeyboardShortcut({ name: "a" }, waiting, "", true, false),
      ).toEqual({ type: "auto-approve" });
    });

    it("A (raw) auto-approves when waiting with pending approvals", () => {
      expect(
        resolveKeyboardShortcut(
          { name: "A", raw: "A" },
          waiting,
          "",
          true,
          false,
        ),
      ).toEqual({ type: "auto-approve" });
    });

    it("A does nothing when not waiting", () => {
      expect(
        resolveKeyboardShortcut({ name: "a" }, idle, "", true, false),
      ).toEqual({ type: "skip" });
    });
  });
});

// ---------------------------------------------------------------------------
// resolveAbortAction
// ---------------------------------------------------------------------------

describe("resolveAbortAction", () => {
  it("returns cancel-command when command not yet cancelled and cancel succeeds", () => {
    const result = resolveAbortAction(false, () => true);
    expect(result).toEqual({ type: "cancel-command" });
  });

  it("returns kill-agent when command already cancelled", () => {
    const result = resolveAbortAction(true, () => true);
    expect(result).toEqual({ type: "kill-agent" });
  });

  it("returns kill-agent when cancel returns false (no command running)", () => {
    const result = resolveAbortAction(false, () => false);
    expect(result).toEqual({ type: "kill-agent" });
  });
});

// ---------------------------------------------------------------------------
// buildOperatorSystemPrompt
// ---------------------------------------------------------------------------

describe("buildOperatorSystemPrompt", () => {
  const target = "https://example.com";

  const state = {
    mode: "auto",
    requireApproval: true,
    currentStage: "recon",
    pendingApprovals: [],
    actionHistory: [],
    stageProgress: {},
  } as unknown as OperatorSessionState;

  it("keeps v2 expertise discoverable without mandatory testing phases", () => {
    const prompt = buildOperatorSystemPrompt(target, state, "default-v2", {
      taskDriven: true,
      skillsCatalog: "available skill catalog",
      approvedPlanContent: "repair inventory",
      findingPolicy: "external",
    });
    expect(prompt).toContain("available skill catalog");
    expect(prompt).toContain("repair inventory");
    expect(prompt).toContain("subsequent user corrections");
    expect(prompt).not.toContain("# Task-Driven Testing");
    expect(prompt).not.toContain("# Strike Mode");
    expect(prompt).not.toContain("# Core Capabilities");
    expect(prompt).not.toContain("document_vulnerability");
  });

  it("includes the target", () => {
    const prompt = buildOperatorSystemPrompt(target, state);
    expect(prompt).toContain("Target: https://example.com");
  });

  it("includes the stage", () => {
    const prompt = buildOperatorSystemPrompt(target, state);
    expect(prompt).toContain("Stage: recon");
  });

  it("shows approval enabled when requireApproval is true", () => {
    const prompt = buildOperatorSystemPrompt(target, state);
    expect(prompt).toContain("Command approval: enabled");
  });

  it("shows approval disabled when requireApproval is false", () => {
    const prompt = buildOperatorSystemPrompt(target, {
      ...state,
      requireApproval: false,
    });
    expect(prompt).toContain("Command approval: disabled");
  });

  it("falls back to 'unknown' when no target", () => {
    const prompt = buildOperatorSystemPrompt(undefined, state);
    expect(prompt).toContain("Target: unknown");
  });

  it("includes the base system prompt", () => {
    const prompt = buildOperatorSystemPrompt(target, state);
    expect(prompt).toContain("# How to work");
    expect(prompt).toContain("# Tool Reference");
  });

  // Regression guard (both directions): the agent harness appends runtime
  // facts ([RUNTIME CONTEXT]) and the [BUNDLED ASSETS] inventory to every
  // system prompt it assembles — custom personas included. The operator
  // persona must NOT embed them itself, or the assembled prompt carries the
  // blocks twice. Assembly coverage lives in
  // src/core/harness/offensiveSecurityAgent.runtimeContext.test.ts.
  it("delegates [RUNTIME CONTEXT] and [BUNDLED ASSETS] to the agent harness", () => {
    const prompt = buildOperatorSystemPrompt(target, state);
    expect(prompt).not.toContain("[RUNTIME CONTEXT]");
    expect(prompt).not.toContain("[ENV CONTEXT]");
    // The base prompt names the block in its wordlist rule; the inventory
    // itself (tier variables) must come only from the harness append.
    expect(prompt).not.toMatch(/TINY_WORDLIST=/);
    expect(prompt).not.toMatch(/DEFAULT_WORDLIST=/);
    expect(prompt).not.toMatch(/LARGE_WORDLIST=/);
    expect(prompt).not.toContain("authoritative inventory");
  });

  it("includes plan mode prompt when agentMode is plan", () => {
    const prompt = buildOperatorSystemPrompt(target, state, "plan");
    expect(prompt).toContain("PLAN MODE");
    expect(prompt).toContain("write_plan");
    expect(prompt).toContain("submit_plan");
  });

  it("does not include plan mode prompt when agentMode is default", () => {
    const prompt = buildOperatorSystemPrompt(target, state, "default");
    expect(prompt).not.toContain("PLAN MODE");
  });

  it("keeps task-driven instructions when the agent mode is omitted", () => {
    const prompt = buildOperatorSystemPrompt(target, state, undefined, {
      taskDriven: true,
    });
    expect(prompt).toContain("# Task-Driven Testing");
  });

  it("exempts authenticated workspace management from pentest task decomposition", () => {
    const prompt = buildOperatorSystemPrompt(target, state, "default", {
      taskDriven: true,
    });
    expect(prompt).toContain(
      "Authenticated workspace management through the workspace tools is not a pentest task",
    );
  });

  it("includes approved plan content when provided outside plan mode", () => {
    const prompt = buildOperatorSystemPrompt(target, state, "default", {
      approvedPlanContent: "Test plan content",
    });
    expect(prompt).toContain("Approved Plan");
    expect(prompt).toContain("Test plan content");
  });

  it("includes refinement block when existingPlanContent provided in plan mode", () => {
    const prompt = buildOperatorSystemPrompt(target, state, "plan", {
      existingPlanContent: "Old plan content",
    });
    expect(prompt).toContain("Do NOT Rewrite");
    expect(prompt).toContain("Old plan content");
  });

  it("does not include plan mode note when agentMode is omitted", () => {
    const prompt = buildOperatorSystemPrompt(target, state);
    expect(prompt).not.toContain("Agent mode: PLAN");
  });

  it("appends skills catalog when provided", () => {
    const catalog =
      "<available_skills>\n\n- **sqli** (web) — SQL injection testing\n\n</available_skills>";
    const prompt = buildOperatorSystemPrompt(target, state, undefined, {
      skillsCatalog: catalog,
    });
    expect(prompt).toContain("# Skills");
    expect(prompt).toContain("<available_skills>");
    expect(prompt).toContain("sqli");
  });

  it("does not include skills catalog section when catalog is undefined", () => {
    const prompt = buildOperatorSystemPrompt(target, state);
    expect(prompt).not.toContain("<available_skills>");
  });

  it("appends active skill instructions", () => {
    const activeSkills = [
      { name: "SQL Injection", instructions: "Step 1: Find params..." },
      { name: "XSS", instructions: "Step 1: Inject payload..." },
    ];
    const prompt = buildOperatorSystemPrompt(target, state, undefined, {
      activeSkillInstructions: activeSkills,
    });
    expect(prompt).toContain("# Active Skill: SQL Injection");
    expect(prompt).toContain("Step 1: Find params...");
    expect(prompt).toContain("# Active Skill: XSS");
    expect(prompt).toContain("Step 1: Inject payload...");
  });

  it("does not include active skills section when array is empty", () => {
    const prompt = buildOperatorSystemPrompt(target, state, undefined, {
      activeSkillInstructions: [],
    });
    expect(prompt).not.toContain("# Active Skill:");
  });
});

// ---------------------------------------------------------------------------
// resolveInputFocused
// ---------------------------------------------------------------------------

describe("resolveInputFocused", () => {
  it("returns true when idle and no dialogs", () => {
    expect(resolveInputFocused("idle", 0, false, -1)).toBe(true);
  });

  it("returns true while running when no queued message is selected", () => {
    expect(resolveInputFocused("running", 0, false, -1)).toBe(true);
  });

  it("returns false while running when a queued message is selected", () => {
    expect(resolveInputFocused("running", 0, false, 0)).toBe(false);
  });

  it("returns false when dialog stack is non-empty", () => {
    expect(resolveInputFocused("idle", 1, false, -1)).toBe(false);
    expect(resolveInputFocused("running", 1, false, -1)).toBe(false);
  });

  it("returns false when external dialog is open", () => {
    expect(resolveInputFocused("idle", 0, true, -1)).toBe(false);
    expect(resolveInputFocused("running", 0, true, -1)).toBe(false);
  });

  it("returns true when waiting (input is active for redirects)", () => {
    expect(resolveInputFocused("waiting", 0, false, -1)).toBe(true);
  });
});

describe("sendNow", () => {
  it("pushes the text as a steer into the run's inbox, then interrupts", () => {
    const push = vi.fn();
    const interrupt = vi.fn(() => true);
    const id = sendNow({ inbox: { push }, interrupt }, "check the admin panel");
    expect(push).toHaveBeenCalledWith(
      expect.objectContaining({
        id,
        origin: "user",
        delivery: "steer",
        text: "check the admin panel",
      }),
    );
    expect(push.mock.invocationCallOrder[0]).toBeLessThan(
      interrupt.mock.invocationCallOrder[0],
    );
  });

  it("reports false without touching anything when no run can be steered", () => {
    const interrupt = vi.fn();
    expect(sendNow(undefined, "x")).toBeUndefined();
    expect(sendNow({ interrupt }, "x")).toBeUndefined();
    expect(interrupt).not.toHaveBeenCalled();
  });
});

describe("unreadSendNow", () => {
  it("returns the sent messages a run ended without reading, and not the ones it read", async () => {
    const inbox = new InProcessInbox(() => false);
    const interrupt = () => true;
    const read = sendNow({ inbox, interrupt }, "read this");
    await inbox.drain({ wait: false });
    const unread = sendNow({ inbox, interrupt }, "never read");
    const sent = [
      { id: read ?? "", inbox, text: "read this" },
      { id: unread ?? "", inbox, text: "never read" },
    ];
    expect((await unreadSendNow(sent)).map((s) => s.text)).toEqual([
      "never read",
    ]);
  });
});

describe("stopSubagent", () => {
  const liveChildren = () => [
    { childId: "c1", parentId: "root" },
    { childId: "g1", parentId: "c1" },
  ];

  it("stops the named child under its own parent as the user, nested ones included", async () => {
    const stop = vi.fn(async () => ({ status: "stopped" as const }));
    await expect(stopSubagent({ liveChildren, stop }, "g1")).resolves.toEqual({
      status: "stopped",
    });
    expect(stop).toHaveBeenCalledWith("c1", "g1", "user");
  });

  it("is not found once the child is no longer live", async () => {
    const stop = vi.fn();
    await expect(stopSubagent({ liveChildren, stop }, "gone")).resolves.toEqual(
      { status: "not_found" },
    );
    expect(stop).not.toHaveBeenCalled();
  });
});

it("restores the saved v2 harness and honors an explicit task-driven workflow", () => {
  expect(
    resolveOperatorDefaultV2Mode({
      resuming: true,
      savedSessionValue: true,
      persistedDefault: false,
    }),
  ).toBe(true);
  expect(
    resolveOperatorDefaultV2Mode({
      resuming: true,
      savedSessionValue: true,
      persistedDefault: true,
      taskDriven: true,
    }),
  ).toBe(false);
  expect(
    resolveOperatorDefaultV2Mode({ resuming: true, persistedDefault: true }),
  ).toBe(false);
  expect(
    resolveOperatorDefaultV2Mode({
      resuming: false,
      persistedDefault: true,
      taskDriven: true,
    }),
  ).toBe(false);
});
