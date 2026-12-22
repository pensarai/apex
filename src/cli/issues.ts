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
import { parseCommandArgs, UsageError } from "./command-args";
import { markCommandFailed } from "./command-exit";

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
                            Without it the retest credits no version: omit it
                            only when the deployed fix is not a saved Pensar
                            version (see \`pensar remediations\`)

Link-pr options:
  --url <url>               URL of the pull request to link (required)
  --remediation-id <id>     The remediation version the pull request carries.
                            Without it a newly linked pull request records no
                            version. Its merge does not mark the version
                            applied: name it on retest once it is deployed

Merging a linked pull request does not close the issue: retest it once the fix
is deployed.

Comments options:
  --page <n>                Page number (default 1)
  --page-size <n>           Comments per page (default 50, max 200)

Comment options:
  --body <text>             Comment text (required)

Comments are returned oldest first. API keys need issues:readComments to list
and issues:writeComments (or issues:write) to post; API-key comments are
attributed to the key owner with sentViaApi: true.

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
  const { values } = parseCommandArgs(args, {
    options: {
      ...STAFF_OPTIONS,
      severity: { type: "string" },
      status: { type: "string" },
      "endpoint-id": { type: "string" },
      "idempotency-key": { type: "string" },
    },
    maxPositionals: 0,
    usage: USAGE.create,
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
  const { values, positionals } = parseCommandArgs(args, {
    options: UPDATE_OPTIONS,
    maxPositionals: 1,
    usage: USAGE.update,
  });
  const [issueId] = positionals;
  if (!issueId) throw new UsageError("give exactly one issue ID", USAGE.update);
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
  const { values, positionals } = parseCommandArgs(args, {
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
    maxPositionals: Number.POSITIVE_INFINITY,
    usage: USAGE["bulk-update"],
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

const USAGE = {
  list: "pensar issues [--status <status>] [--severity <sev>] [--scan <scanId>] [--branch <branch>]",
  get: "pensar issues get <issueId> [--json]",
  evidence: "pensar issues evidence <issueId> [--json]",
  retests: "pensar issues retests <issueId> [--json]",
  update: "pensar issues update <issueId> [--status <status>] ...",
  "bulk-update":
    "pensar issues bulk-update <issueId...> --status <status> [options]",
  create: "pensar issues create --name <title> --description <text> [options]",
  retest: "pensar issues retest <issueId> [--remediation-id <id>]",
  "link-pr":
    "pensar issues link-pr <issueId> --url <prUrl> [--remediation-id <id>]",
  prs: "pensar issues prs <issueId>",
  comments: "pensar issues comments <issueId> [--page <n>] [--page-size <n>]",
  comment: 'pensar issues comment <issueId> --body "<text>"',
} as const;

function print(result: unknown): void {
  console.log(JSON.stringify(result, null, 2));
}

async function run(sub: string | undefined, args: string[]): Promise<void> {
  if (sub === "get" || sub === "evidence" || sub === "retests") {
    const { values, positionals } = parseCommandArgs(args.slice(1), {
      options: { json: { type: "boolean" } },
      maxPositionals: 1,
      usage: USAGE[sub],
    });
    const [issueId] = positionals;
    if (!issueId) throw new UsageError("issue ID is required", USAGE[sub]);
    const result =
      sub === "get"
        ? await getIssue(issueId)
        : sub === "evidence"
          ? await getIssueEvidence(issueId)
          : await listIssueRetests(issueId);
    console.log(
      values.json ? JSON.stringify(result, null, 2) : formatIssueRead(result),
    );
  } else if (sub === "update") {
    await update(args.slice(1));
  } else if (sub === "bulk-update") {
    await bulkUpdate(args.slice(1));
  } else if (sub === "create") {
    await create(args.slice(1));
  } else if (sub === "retest") {
    const { values, positionals } = parseCommandArgs(args.slice(1), {
      options: { "remediation-id": { type: "string" } },
      maxPositionals: 1,
      usage: USAGE.retest,
    });
    const [issueId] = positionals;
    if (!issueId) throw new UsageError("issue ID is required", USAGE.retest);
    print(
      await retestIssue(issueId, { remediationId: values["remediation-id"] }),
    );
  } else if (sub === "link-pr") {
    const { values, positionals } = parseCommandArgs(args.slice(1), {
      options: {
        url: { type: "string" },
        "remediation-id": { type: "string" },
      },
      maxPositionals: 1,
      usage: USAGE["link-pr"],
    });
    const [issueId] = positionals;
    if (!issueId || !values.url) {
      throw new UsageError("issue ID and --url are required", USAGE["link-pr"]);
    }
    print(
      await linkPullRequest(issueId, values.url, {
        remediationId: values["remediation-id"],
      }),
    );
  } else if (sub === "comments") {
    const { values, positionals } = parseCommandArgs(args.slice(1), {
      options: { page: { type: "string" }, "page-size": { type: "string" } },
      maxPositionals: 1,
      usage: USAGE.comments,
    });
    const [issueId] = positionals;
    if (!issueId) throw new UsageError("issue ID is required", USAGE.comments);
    print(
      await listIssueComments(issueId, {
        page: values.page ? Number(values.page) : undefined,
        pageSize: values["page-size"] ? Number(values["page-size"]) : undefined,
      }),
    );
  } else if (sub === "comment") {
    const { values, positionals } = parseCommandArgs(args.slice(1), {
      options: { body: { type: "string" } },
      maxPositionals: 1,
      usage: USAGE.comment,
    });
    const [issueId] = positionals;
    if (!issueId || !values.body) {
      throw new UsageError("issue ID and --body are required", USAGE.comment);
    }
    print(await createIssueComment(issueId, values.body));
  } else if (sub === "prs") {
    const { positionals } = parseCommandArgs(args.slice(1), {
      options: {},
      maxPositionals: 1,
      usage: USAGE.prs,
    });
    const [issueId] = positionals;
    if (!issueId) throw new UsageError("issue ID is required", USAGE.prs);
    print(await listIssuePullRequests(issueId));
  } else if (!sub || sub === "list" || sub.startsWith("--")) {
    const { values } = parseCommandArgs(sub === "list" ? args.slice(1) : args, {
      options: {
        scan: { type: "string" },
        status: { type: "string" },
        severity: { type: "string" },
        branch: { type: "string" },
      },
      maxPositionals: 0,
      usage: USAGE.list,
    });
    print(
      await listIssues({
        scanId: values.scan,
        status: values.status,
        severity: values.severity,
        branch: values.branch,
      }),
    );
  } else {
    console.error(`Error: Unknown subcommand "${sub}"`);
    showHelp();
    markCommandFailed();
  }
}

export async function runIssuesCommand(args: string[]): Promise<void> {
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
    await run(sub, args);
  } catch (err) {
    if (err instanceof UsageError) {
      console.error(`Error: ${err.message}`);
      console.error(`Usage: ${err.usage}`);
    } else {
      console.error(
        `\nError: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
    return markCommandFailed();
  }
}
