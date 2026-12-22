#!/usr/bin/env bun

/**
 * pensar remediations — Read, request and refine an issue's remediation
 * versions via the Pensar API
 *
 * Usage:
 *   pensar remediations list <issueId>                  List versions, newest first
 *   pensar remediations get <remediationId>             Get a version
 *   pensar remediations get --issue <issueId>           Get the current version
 *   pensar remediations handoff <issueId> [--remediation-id <id>]
 *                                                       Get the coding-agent prompt
 *   pensar remediations request <issueId>               Queue a new remediation
 *   pensar remediations refine <remediationId> --patch-file <file|->
 *                                                       Save your patch as the next version
 */

import { readFile } from "node:fs/promises";
import { buffer } from "node:stream/consumers";
import {
  getCurrentRemediation,
  getRemediation,
  getRemediationHandoff,
  listRemediations,
  refineRemediation,
  requestRemediation,
} from "../core/api";
import { parseCommandArgs, UsageError } from "./command-args";
import { markCommandFailed } from "./command-exit";
import { REFINE_PATCH_COMMAND } from "./refine-patch";

function showHelp(): void {
  console.log(`pensar remediations — Read, request and refine remediations via the Pensar API

A remediation is an issue's patch, kept as numbered versions. Hand a version to
a coding agent, then link its pull request with
\`pensar issues link-pr <issueId> --url <url> --remediation-id <id>\` and, once
it is deployed, \`pensar issues retest <issueId> --remediation-id <id>\`.

Usage:
  pensar remediations list <issueId>               List versions, newest first
  pensar remediations get <remediationId>          Get a version: its patch,
                                                   files and handoff prompt
  pensar remediations get --issue <issueId>        Get the issue's current version
  pensar remediations handoff <issueId> [--remediation-id <id>]
                                                   Get the prompt that hands the
                                                   issue to a coding agent
  pensar remediations request <issueId>            Queue Pensar's patching agent
                                                   to generate a new version
  pensar remediations refine <remediationId> --patch-file <file|->
                                                   Save your own patch as the
                                                   next version

<issueId> accepts the issue UUID or its label (e.g. VULN-000123).

Handoff options:
  --remediation-id <id>   The version to hand off (default: the current one).
                          An issue with no remediation still gets a prompt.

Refine options:
  --patch-file <file|->   The complete patch that replaces this version, as
                          UTF-8 text; - reads stdin (required)

The patch covers every file the version should change. Stage those files,
new ones included, and pass the diff of the index:

  git add <file>...
  ${REFINE_PATCH_COMMAND} \\
    | pensar remediations refine <remediationId> --patch-file -

A plain \`git diff\` leaves out files Git does not track yet.

Refine is refused when the version is no longer current, and needs a user
login: a workspace API key has no author to attribute the version to.

Output is the API's JSON.

Options:
  -h, --help              Show this help message`);
}

const USAGE = {
  list: "pensar remediations list <issueId>",
  request: "pensar remediations request <issueId>",
  get: "pensar remediations get <remediationId> | --issue <issueId>",
  handoff: "pensar remediations handoff <issueId> [--remediation-id <id>]",
  refine: "pensar remediations refine <remediationId> --patch-file <file|->",
} as const;

// The API takes the patch as UTF-8 text: decode it byte-exact (a BOM kept) or refuse it.
async function readPatch(
  file: string,
  stdin: NodeJS.ReadableStream,
): Promise<string> {
  const bytes = file === "-" ? await buffer(stdin) : await readFile(file);
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
      bytes,
    );
  } catch {
    throw new UsageError(
      `${file === "-" ? "stdin" : file} is not valid UTF-8: the remediation API takes UTF-8 text patches`,
      USAGE.refine,
    );
  }
}

async function run(
  sub: string,
  args: string[],
  stdin: NodeJS.ReadableStream,
): Promise<unknown> {
  if (sub === "list" || sub === "request") {
    const { positionals } = parseCommandArgs(args, {
      options: {},
      maxPositionals: 1,
      usage: USAGE[sub],
    });
    const [issueId] = positionals;
    if (!issueId) throw new UsageError("issue ID is required", USAGE[sub]);
    return sub === "list"
      ? listRemediations(issueId)
      : requestRemediation(issueId);
  }
  if (sub === "get") {
    const { values, positionals } = parseCommandArgs(args, {
      options: { issue: { type: "string" } },
      maxPositionals: 1,
      usage: USAGE.get,
    });
    const [id] = positionals;
    if (Boolean(id) === Boolean(values.issue)) {
      throw new UsageError(
        "give a remediation ID or --issue <issueId>, not both",
        USAGE.get,
      );
    }
    return values.issue
      ? getCurrentRemediation(values.issue)
      : getRemediation(id as string);
  }
  if (sub === "handoff") {
    const { values, positionals } = parseCommandArgs(args, {
      options: { "remediation-id": { type: "string" } },
      maxPositionals: 1,
      usage: USAGE.handoff,
    });
    const [issueId] = positionals;
    if (!issueId) throw new UsageError("issue ID is required", USAGE.handoff);
    return getRemediationHandoff(issueId, {
      remediationId: values["remediation-id"],
    });
  }
  if (sub === "refine") {
    const { values, positionals } = parseCommandArgs(args, {
      options: { "patch-file": { type: "string" } },
      maxPositionals: 1,
      usage: USAGE.refine,
    });
    const [id] = positionals;
    const file = values["patch-file"];
    if (!id || !file) {
      throw new UsageError(
        "remediation ID and --patch-file are required",
        USAGE.refine,
      );
    }
    const patch = await readPatch(file, stdin);
    if (!patch.trim()) throw new UsageError("the patch is empty", USAGE.refine);
    return refineRemediation(id, patch);
  }
  console.error(`Error: unknown subcommand "${sub}"`);
  showHelp();
  markCommandFailed();
  return undefined;
}

export async function runRemediationsCommand(
  args: string[],
  stdin: NodeJS.ReadableStream = process.stdin,
): Promise<void> {
  const sub = args[0];

  if (
    !sub ||
    sub === "help" ||
    args.includes("--help") ||
    args.includes("-h")
  ) {
    showHelp();
    return;
  }

  try {
    const result = await run(sub, args.slice(1), stdin);
    if (result !== undefined) console.log(JSON.stringify(result, null, 2));
  } catch (err) {
    if (err instanceof UsageError) {
      console.error(`Error: ${err.message}`);
      console.error(`Usage: ${err.usage}`);
    } else {
      console.error(
        `\nError: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
    markCommandFailed();
  }
}
