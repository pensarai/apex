import { describe, expect, it } from "vitest";
import { apexRegistries } from "../registry";
import { BROWSER_TOOL_NAMES } from "./browserTools";
import { EMAIL_TOOL_NAMES } from "./email";
import {
  PLAN_MODE_TOOL_NAMES,
  TOOL_REGISTRY,
  WORKSPACE_TOOL_NAMES,
  WORKSPACE_WRITE_TOOL_NAMES,
} from "./index";
import { APEX_TOOLSETS } from "./metadata";
import { SMS_TOOL_NAMES } from "./smsListMessages";

const EFFECTS = new Set(["read", "sandbox", "write", "destructive", "input"]);
const NEEDS = new Set(["sandbox", "browser", "network"]);
const TOOLSETS = new Set<string>(APEX_TOOLSETS);

function namesIn(toolset: string): string[] {
  return TOOL_REGISTRY.filter((entry) => entry.toolset === toolset).map(
    (entry) => entry.name,
  );
}

describe("tool metadata", () => {
  it("every registry entry declares a valid effect, toolset and needs", () => {
    for (const entry of TOOL_REGISTRY as readonly Record<string, unknown>[]) {
      const where = `tool "${String(entry.name)}"`;
      expect(EFFECTS.has(entry.effect as string), where).toBe(true);
      expect(TOOLSETS.has(entry.toolset as string), where).toBe(true);
      if (entry.sensitive !== undefined) {
        expect(typeof entry.sensitive, where).toBe("boolean");
      }
      if (entry.needs !== undefined) {
        expect(Array.isArray(entry.needs), where).toBe(true);
        for (const need of entry.needs as unknown[]) {
          expect(NEEDS.has(need as string), where).toBe(true);
        }
      }
    }
  });

  it("carries the metadata onto the Apex tool registry", () => {
    for (const entry of TOOL_REGISTRY) {
      const registered = apexRegistries.tools.get(entry.name);
      expect(registered.effect).toBe(entry.effect);
      expect(registered.toolset).toBe(entry.toolset);
    }
  });

  it("uses every declared toolset", () => {
    expect(new Set(TOOL_REGISTRY.map((entry) => entry.toolset))).toEqual(
      TOOLSETS,
    );
  });
});

describe("lists derived from metadata match the hand-kept lists they replaced", () => {
  it("WORKSPACE_TOOL_NAMES", () => {
    expect(WORKSPACE_TOOL_NAMES).toEqual([
      "list_workspace_domains",
      "create_workspace_domain",
      "list_workspace_apps",
      "create_workspace_app",
      "update_workspace_app",
      "list_workspace_endpoints",
      "create_workspace_endpoint",
      "update_workspace_endpoint",
    ]);
  });

  it("WORKSPACE_WRITE_TOOL_NAMES", () => {
    expect(WORKSPACE_WRITE_TOOL_NAMES).toEqual([
      "create_workspace_domain",
      "create_workspace_app",
      "update_workspace_app",
      "create_workspace_endpoint",
      "update_workspace_endpoint",
    ]);
  });

  // Consumers treat this list as a set; the derivation emits registry order.
  it("PLAN_MODE_TOOL_NAMES", () => {
    expect([...PLAN_MODE_TOOL_NAMES].sort()).toEqual(
      [
        "browser_navigate",
        "browser_snapshot",
        "browser_screenshot",
        "browser_click",
        "browser_fill",
        "browser_evaluate",
        "browser_console",
        "browser_get_cookies",
        "execute_command",
        "command_job",
        "http_request",
        "read_file",
        "list_files",
        "glob",
        "grep",
        "query_whitebox_catalog",
        "git_status",
        "git_diff",
        "delegate_to_auth_subagent",
        "complete_authentication",
        "extract_js_endpoints",
        "crawl_authenticated_area",
        "detect_auth_scheme",
        "probe_auth_endpoints",
        "provide_comparison_results",
        "list_whitebox_candidates",
        "poll_whitebox_job",
        "read_whitebox_artifact",
        "add_memory",
        "list_memories",
        "get_memory",
        "list_prompt_injections",
        "email_list_inboxes",
        "email_list_messages",
        "email_get_message",
        "email_search_messages",
        "email_get_attachments",
        "sms_list_messages",
        "web_search",
        "get_page",
        "write_plan",
        "submit_plan",
        "create_task",
        "update_task",
        "list_tasks",
      ].sort(),
    );
    expect(new Set(PLAN_MODE_TOOL_NAMES).size).toBe(
      PLAN_MODE_TOOL_NAMES.length,
    );
  });

  it("toolsets agree with the per-family name lists", () => {
    expect(namesIn("browser")).toEqual([...BROWSER_TOOL_NAMES]);
    expect(namesIn("messaging")).toEqual([
      ...EMAIL_TOOL_NAMES,
      ...SMS_TOOL_NAMES,
    ]);
  });

  // Console's trace scrubber blocks these Apex tools by name today.
  it("marks every Apex tool Console scrubs from traces as sensitive", () => {
    const sensitive = new Set<string>(
      TOOL_REGISTRY.filter(
        (entry) => "sensitive" in entry && entry.sensitive,
      ).map((entry) => entry.name),
    );
    for (const name of [
      "clone_repository",
      "browser_fill",
      "browser_evaluate",
      "email_get_message",
      "email_list_messages",
      "email_search_messages",
      "email_get_attachments",
      "sms_list_messages",
      "read_callback_hits",
    ]) {
      expect(sensitive.has(name), name).toBe(true);
    }
  });
});
