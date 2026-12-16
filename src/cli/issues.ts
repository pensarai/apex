#!/usr/bin/env bun

/**
 * pensar issues — Manage security issues via the Pensar API
 *
 * All commands operate on the selected workspace (set via `pensar login`).
 *
 * Usage:
 *   pensar issues [filters]                       List issues in the workspace
 *   pensar issues get <issueId> [--json]          Get issue details
 *   pensar issues evidence <issueId> [--json]     Get finding evidence
 *   pensar issues retests <issueId> [--json]      List retest history
 *   pensar issues update <issueId> [opts]         Update an issue
 *   pensar issues bulk-update <issueId...> [opts] Update up to 500 issues at once
 *   pensar issues retest <issueId> [--remediation-id <id>]
 *                                                 Retest an issue
 *   pensar issues link-pr <issueId> --url <url> [--remediation-id <id>]
 *                                                 Link a pull request to an issue
 *   pensar issues prs <issueId>                   List pull requests linked to an issue
 *   pensar issues comments <issueId>              List review comments on an issue
 *   pensar issues comment <issueId> --body <text> Post a comment on an issue
 */

import { readFile } from "node:fs/promises";
import { text } from "node:stream/consumers";
import { parseArgs } from "node:util";
import type {
  BulkUpdateIssuesResult,
  ClosedDisposition,
  CreateIssueInput,
  StaffIssueFields,
} from "../core/api";
import {
  bulkUpdateIssues,
  CLOSED_DISPOSITIONS,
  createIssue,
  createIssueComment,
  getIssue,
  getIssueEvidence,
  linkPullRequest,
  listIssueComments,
  listIssuePullRequests,
  listIssueRetests,
  listIssues,
  retestIssue,
  updateIssue,
} from "../core/api";
import { markCommandFailed } from "./command-exit";

function getFlag(flag: string, argv: string[]): string | undefined {
  const idx = argv.indexOf(flag);
  return idx !== -1 && idx + 1 < argv.length ? argv[idx + 1] : undefined;
}

// An optional flag given at most once, as `flag value` or `flag=value`: null means bare, empty or repeated.
function optionValue(flag: string, argv: string[]): string | undefined | null {
  const uses = argv.filter((arg) => arg === flag || arg.startsWith(`${flag}=`));
  if (uses.length === 0) return undefined;
  if (uses.length > 1) return null;
  const value =
    uses[0] === flag ? getFlag(flag, argv) : uses[0]?.slice(flag.length + 1);
  return value && !value.startsWith("-") ? value : null;
}

function showHelp(): void {
  console.log(`pensar issues — Manage security issues via the Pensar API

All commands operate on the selected workspace (set via \`pensar login\`).

Usage:
  pensar issues [filters]                        List issues in the workspace
  pensar issues get <issueId> [--json]           Get issue details
  pensar issues evidence <issueId> [--json]      Get finding evidence
  pensar issues retests <issueId> [--json]       List retest history
  pensar issues update <issueId> [options]       Update an issue
  pensar issues bulk-update <issueId...> --status <status> [options]
                                                 Update up to 500 issues at once
  pensar issues retest <issueId> [--remediation-id <id>]
                                                 Retest an issue
  pensar issues link-pr <issueId> --url <url> [--remediation-id <id>]
                                                 Link a pull request to an issue
  pensar issues prs <issueId>                    List pull requests linked to an issue
  pensar issues comments <issueId>               List review comments on an issue
  pensar issues comment <issueId> --body <text>  Post a comment on an issue

<issueId> accepts the issue UUID or its label (e.g. VULN-000123).

Issue details include "label" (e.g. VULN-000123) and "url", a deep link to the
issue in the Console. Lists include the label as "issueLabel".

List filters:
  --status <status>     Filter: open, closed, false-positive, in-review
  --severity <sev>      Filter: critical, high, medium, low
  --scan <scanId>       Filter by scan ID
  --branch <branch>     Filter by branch

Update options:
  --status <status>         New status
  --closed-reason <reason>  Reason for closing
  --closed-comments <text>  Additional comments
  --disposition <value>     Why it is closed: resolved, duplicate, wont-fix,
                            out-of-scope, risk-accepted
  --duplicate-of <issueId>  The issue this one duplicates (UUID or label);
                            required with --disposition duplicate
  --application <id>        Link the issue to an application (UUID); it must be
                            live in the workspace and accessible to you
  --false-positive          Flag as false positive
  --fp-reason <reason>      Reason for false positive flag

Bulk-update options:
  --status <status>         Status for every issue (required unless --application)
  --application <id>        Link every issue to an application (UUID)
  --closed-reason <reason>  Reason for closing, shared by every issue
  --closed-comments <text>  Comments, shared by every issue
  --disposition <value>     Close verdict for every issue (as for update)
  --duplicate-of <issueId>  The original every issue duplicates
  --ids-file <file|->       Read issue IDs or labels, one per line; - reads stdin
  --dry-run                 Show what would change without writing anything

  Issues come as arguments (comma-separated is fine), from --ids-file, or both.

Retest options:
  --remediation-id <id>     The remediation version you deployed: Pensar records
                            it as applied, and a passing retest verifies it.
                            Omit it when the deployed fix is not a saved Pensar
                            version (see \`pensar remediations\`)

Link-pr options:
  --url <url>               URL of the pull request to link (required)
  --remediation-id <id>     The remediation version the pull request applies;
                            omitted, its merge applies no version

Merging a linked pull request does not close the issue: retest it once the fix
is deployed.

Comments options:
  --page <n>                Page number (default 1)
  --page-size <n>           Comments per page (default 50, max 200)

Comment options:
  --body <text>             Comment text (required)

Comments are returned oldest first. Posting requires a user login; a workspace
API key has no author to attribute a comment to.

Options:
  --json                   Print the unchanged API JSON for get, evidence,
                           retests, bulk-update
  -h, --help                Show this help message`);
}

// Hidden from showHelp: only Pensar staff can use these.
function showStaffHelp(): void {
  console.log(`pensar issues: Pensar staff commands (other credentials get a 403)

  pensar issues create --name <title> --description <text> [options]
  pensar issues update <issueId> [options]

Create only:
  --severity <sev>            Default medium; ignored when --cvss-vector is set
  --status <status>           Default open
  --endpoint-id <uuid>        Also sets the application
  --idempotency-key <key>     A retry with the same key returns the first finding

Create and update:
  --name <title>
  --description <text>
  --cvss-vector <vector>      CVSS 4.0; score and severity are derived
  --cwe <ids>                 Comma-separated, e.g. CWE-89,CWE-564
  --location <path>
  --start-line <n>
  --end-line <n>
  --branch <branch>
  --application-id <uuid>     Same as --application
  --poc-file <file.json>      {"fileName": "...", "contents": "..."}
  --evidence-file <file.json> The evidence steps envelope
  --pr-title <title>
  --pr-description <text>`);
}

const STAFF_OPTIONS = {
  name: { type: "string" },
  description: { type: "string" },
  "cvss-vector": { type: "string" },
  cwe: { type: "string" },
  location: { type: "string" },
  "start-line": { type: "string" },
  "end-line": { type: "string" },
  branch: { type: "string" },
  "application-id": { type: "string" },
  "poc-file": { type: "string" },
  "evidence-file": { type: "string" },
  "pr-title": { type: "string" },
  "pr-description": { type: "string" },
} as const;

type StaffValues = Partial<Record<keyof typeof STAFF_OPTIONS, string>>;

async function staffFields(v: StaffValues): Promise<StaffIssueFields> {
  const line = (value?: string) => {
    if (value === undefined) return undefined;
    if (!/^\d+$/.test(value)) throw new Error(`not a line number: ${value}`);
    return Number(value);
  };
  const json = async (file?: string) =>
    file === undefined ? undefined : JSON.parse(await readFile(file, "utf8"));
  return {
    cvss:
      v["cvss-vector"] === undefined ? undefined : { vector: v["cvss-vector"] },
    cweMapping: v.cwe
      ?.split(",")
      .map((id) => id.trim())
      .filter(Boolean),
    location: v.location,
    startLineNumber: line(v["start-line"]),
    endLineNumber: line(v["end-line"]),
    branch: v.branch,
    application: v["application-id"],
    poc: await json(v["poc-file"]),
    evidenceSteps: await json(v["evidence-file"]),
    prTitle: v["pr-title"],
    prDescription: v["pr-description"],
  };
}

async function create(args: string[]): Promise<void> {
  const { values } = parseArgs({
    args,
    options: {
      ...STAFF_OPTIONS,
      severity: { type: "string" },
      status: { type: "string" },
      "endpoint-id": { type: "string" },
      "idempotency-key": { type: "string" },
    },
  });
  if (!values.name || !values.description) {
    console.error("Error: --name and --description are required");
    return markCommandFailed();
  }
  const result = await createIssue({
    ...(await staffFields(values)),
    name: values.name,
    description: values.description,
    severity: values.severity as CreateIssueInput["severity"],
    status: values.status as IssueStatus | undefined,
    endpointId: values["endpoint-id"],
    idempotencyKey: values["idempotency-key"],
  });
  console.log(JSON.stringify(result, null, 2));
}

const UPDATE_OPTIONS = {
  status: { type: "string" },
  "closed-reason": { type: "string" },
  "closed-comments": { type: "string" },
  disposition: { type: "string" },
  "duplicate-of": { type: "string" },
  "false-positive": { type: "boolean" },
  "fp-reason": { type: "string" },
  application: { type: "string" },
  ...STAFF_OPTIONS,
} as const;

async function update(args: string[]): Promise<void> {
  const { values, positionals } = parseArgs({
    args,
    options: UPDATE_OPTIONS,
    allowPositionals: true,
  });
  const [issueId] = positionals;
  if (positionals.length !== 1) {
    console.error("Error: give exactly one issue ID");
    console.error(
      "Usage: pensar issues update <issueId> [--status <status>] ...",
    );
    return markCommandFailed();
  }
  const disposition = values.disposition;
  if (
    disposition !== undefined &&
    !(CLOSED_DISPOSITIONS as readonly string[]).includes(disposition)
  ) {
    console.error(
      `Error: invalid --disposition "${disposition}". Accepted: ${CLOSED_DISPOSITIONS.join(", ")}`,
    );
    return markCommandFailed();
  }
  const duplicateOf = values["duplicate-of"];
  if ((disposition === "duplicate") !== (duplicateOf !== undefined)) {
    console.error(
      "Error: --disposition duplicate requires --duplicate-of <issueId>, and --duplicate-of requires --disposition duplicate",
    );
    return markCommandFailed();
  }
  const application = values.application ?? values["application-id"];
  if (
    values.application !== undefined &&
    values["application-id"] !== undefined &&
    values.application !== values["application-id"]
  ) {
    console.error("Error: give --application or --application-id, not both");
    return markCommandFailed();
  }
  const result = await updateIssue(issueId, {
    status: values.status as IssueStatus | undefined,
    closedReason: values["closed-reason"],
    closedComments: values["closed-comments"],
    closedDisposition: disposition as ClosedDisposition | undefined,
    duplicateOf,
    userFlaggedFalsePositive: values["false-positive"] || undefined,
    userFlaggedFalsePositiveReason: values["fp-reason"],
    name: values.name,
    description: values.description,
    ...(await staffFields(values)),
    application,
  });
  console.log(JSON.stringify(result, null, 2));
}

type IssueStatus = "open" | "closed" | "false-positive" | "in-review";

function formatBulkResult(result: BulkUpdateIssuesResult): string {
  const show = (value: unknown) =>
    value == null
      ? "none"
      : typeof value === "string"
        ? value
        : JSON.stringify(value);
  const lines = result.updated.map(({ issueLabel, id, changes }) => {
    const summary = changes
      .map((c) => `${c.field} ${show(c.from)} -> ${show(c.to)}`)
      .join("; ");
    return `${issueLabel ?? id}: ${summary || "no change"}`;
  });
  if (result.dryRun) lines.push("Dry run: nothing written.");
  return lines.join("\n");
}

async function bulkUpdate(args: string[]): Promise<void> {
  const { values, positionals } = parseArgs({
    args,
    options: {
      status: { type: "string" },
      application: { type: "string" },
      "closed-reason": { type: "string" },
      "closed-comments": { type: "string" },
      disposition: { type: "string" },
      "duplicate-of": { type: "string" },
      "ids-file": { type: "string" },
      "dry-run": { type: "boolean" },
      json: { type: "boolean" },
    },
    allowPositionals: true,
  });
  const ids = positionals.flatMap((value) => value.split(","));
  const file = values["ids-file"];
  if (file !== undefined) {
    const lines =
      file === "-" ? await text(process.stdin) : await readFile(file, "utf8");
    ids.push(...lines.split(/\r?\n/));
  }
  if (values.status === undefined && values.application === undefined) {
    console.error("Error: give --status or --application");
    return markCommandFailed();
  }
  const result = await bulkUpdateIssues({
    issueIds: [...new Set(ids.map((id) => id.trim()).filter(Boolean))],
    status: values.status as IssueStatus | undefined,
    application: values.application,
    closedDisposition: values.disposition as ClosedDisposition | undefined,
    duplicateOf: values["duplicate-of"],
    closedReason: values["closed-reason"],
    closedComments: values["closed-comments"],
    dryRun: values["dry-run"] || undefined,
  });
  console.log(
    values.json ? JSON.stringify(result, null, 2) : formatBulkResult(result),
  );
}

function formatIssueRead(value: unknown, indent = ""): string {
  if (value === null) return "None";
  if (Array.isArray(value)) {
    if (value.length === 0) return "None";
    return value
      .map(
        (entry, index) =>
          `${indent}${index + 1}. ${formatIssueRead(entry, `${indent}   `).trimStart()}`,
      )
      .join("\n");
  }
  if (typeof value === "object") {
    return Object.entries(value)
      .map(([key, entry]) => {
        const label = key.replace(/([a-z0-9])([A-Z])/g, "$1 $2").toLowerCase();
        const heading = label.charAt(0).toUpperCase() + label.slice(1);
        const nested = entry !== null && typeof entry === "object";
        return `${indent}${heading}:${nested ? "\n" : " "}${formatIssueRead(entry, nested ? `${indent}  ` : indent)}`;
      })
      .join("\n");
  }
  return String(value).replace(/\n/g, `\n${indent}`);
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const sub = args[0];

  // `--help` anywhere wins, so `pensar issues update --help` prints usage
  // instead of forwarding "--help" through as an issue id.
  if (sub === "help" && args.includes("--staff")) {
    showStaffHelp();
    return;
  }
  if (sub === "help" || args.includes("--help") || args.includes("-h")) {
    showHelp();
    return;
  }

  try {
    if (sub === "get" || sub === "evidence" || sub === "retests") {
      const issueId = args[1];
      if (!issueId || issueId.startsWith("-")) {
        console.error("Error: issue ID is required");
        console.error(`Usage: pensar issues ${sub} <issueId> [--json]`);
        return markCommandFailed();
      }
      const result =
        sub === "get"
          ? await getIssue(issueId)
          : sub === "evidence"
            ? await getIssueEvidence(issueId)
            : await listIssueRetests(issueId);
      console.log(
        args.includes("--json")
          ? JSON.stringify(result, null, 2)
          : formatIssueRead(result),
      );
    } else if (sub === "update") {
      await update(args.slice(1));
    } else if (sub === "bulk-update") {
      await bulkUpdate(args.slice(1));
    } else if (sub === "create") {
      await create(args.slice(1));
    } else if (sub === "retest") {
      const issueId = args[1];
      const remediationId = optionValue("--remediation-id", args);
      if (!issueId || issueId.startsWith("--") || remediationId === null) {
        console.error("Error: issue ID is required");
        console.error(
          "Usage: pensar issues retest <issueId> [--remediation-id <id>]",
        );
        return markCommandFailed();
      }
      const result = await retestIssue(issueId, { remediationId });
      console.log(JSON.stringify(result, null, 2));
    } else if (sub === "link-pr") {
      const issueId = args[1];
      const url = getFlag("--url", args);
      const remediationId = optionValue("--remediation-id", args);
      if (
        !issueId ||
        issueId.startsWith("--") ||
        !url ||
        remediationId === null
      ) {
        console.error("Error: issue ID and --url are required");
        console.error(
          "Usage: pensar issues link-pr <issueId> --url <prUrl> [--remediation-id <id>]",
        );
        return markCommandFailed();
      }
      const result = await linkPullRequest(issueId, url, { remediationId });
      console.log(JSON.stringify(result, null, 2));
    } else if (sub === "comments") {
      const issueId = args[1];
      if (!issueId || issueId.startsWith("--")) {
        console.error("Error: issue ID is required");
        console.error("Usage: pensar issues comments <issueId>");
        return markCommandFailed();
      }
      const page = getFlag("--page", args);
      const pageSize = getFlag("--page-size", args);
      const result = await listIssueComments(issueId, {
        page: page ? Number(page) : undefined,
        pageSize: pageSize ? Number(pageSize) : undefined,
      });
      console.log(JSON.stringify(result, null, 2));
    } else if (sub === "comment") {
      const issueId = args[1];
      const body = getFlag("--body", args);
      if (!issueId || issueId.startsWith("--") || !body) {
        console.error("Error: issue ID and --body are required");
        console.error('Usage: pensar issues comment <issueId> --body "<text>"');
        return markCommandFailed();
      }
      const result = await createIssueComment(issueId, body);
      console.log(JSON.stringify(result, null, 2));
    } else if (sub === "prs") {
      const issueId = args[1];
      if (!issueId) {
        console.error("Error: issue ID is required");
        console.error("Usage: pensar issues prs <issueId>");
        return markCommandFailed();
      }
      const result = await listIssuePullRequests(issueId);
      console.log(JSON.stringify(result, null, 2));
    } else if (!sub || sub === "list" || sub.startsWith("--")) {
      const issues = await listIssues({
        scanId: getFlag("--scan", args),
        status: getFlag("--status", args),
        severity: getFlag("--severity", args),
        branch: getFlag("--branch", args),
      });
      console.log(JSON.stringify(issues, null, 2));
    } else {
      console.error(`Error: Unknown subcommand "${sub}"`);
      showHelp();
      return markCommandFailed();
    }
  } catch (err) {
    console.error(
      `\nError: ${err instanceof Error ? err.message : String(err)}`,
    );
    return markCommandFailed();
  }
}

await main();
