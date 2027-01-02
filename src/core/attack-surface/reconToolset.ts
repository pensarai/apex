import type { ToolName } from "../tools";

/**
 * Tool rosters shared by the generalized attack-surface agent and its
 * `recon-worker` sub-agents. Recon is analysis, so the roster reads source,
 * the connected context and what an unauthenticated visitor sees: no form
 * filling, clicking, in-page scripts, desktop control or inboxes, which are
 * how an agent signs in and changes state. That testing is the pentest's job.
 * The orchestrator additionally gets the spawn + report tools; a worker omits
 * them so it cannot recursively fan out or finalize the run.
 */

/** Primitive toolset shared by the orchestrator and every recon worker. */
export const RECON_WORKER_TOOLS: ToolName[] = [
  // Passive browser reads for SPAs and JS-heavy apps.
  "browser_navigate",
  "browser_snapshot",
  "browser_screenshot",
  "browser_console",
  "browser_get_cookies",
  // Shell for unpacking and reading source, HTTP for reachability checks.
  "execute_command",
  "command_job",
  "http_request",
  // Code navigation over cloned repositories.
  "read_file",
  "list_files",
  "glob",
  "grep",
  // Research.
  "web_search",
  "get_page",
  // Map an origin to source and document the topology behind it.
  "clone_repository",
  "document_boundary",
  "document_component",
  "document_flow",
  "document_control",
  "document_threat",
  "document_attack_path",
  "update_record",
  "read_records",
  // Offered only when the host supplies skills.
  "read_skill",
];

/**
 * The orchestrator's roster: the shared primitives plus the ability to spawn
 * scoped recon workers and to finalize the run with an attack-surface report.
 */
export const GENERALIZED_ATTACK_SURFACE_TOOLS: ToolName[] = [
  ...RECON_WORKER_TOOLS,
  "review_topology",
  "retire_record",
  "merge_records",
  "spawn_recon_agent",
  "verify_records",
  "send_message",
  "stop_agent",
  "list_sessions",
  "read_session",
  "search_sessions",
  "create_attack_surface_report",
];
