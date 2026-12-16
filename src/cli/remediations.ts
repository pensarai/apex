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
import { text } from "node:stream/consumers";
import { parseArgs } from "node:util";
import {
  getCurrentRemediation,
  getRemediation,
  getRemediationHandoff,
  listRemediations,
  refineRemediation,
  requestRemediation,
} from "../core/api";
import { markCommandFailed } from "./command-exit";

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
                          \`git -c core.quotePath=false diff --no-renames\`
                          prints it; - reads stdin (required)

Refine is refused when the version is no longer current, and needs a user
login: a workspace API key has no author to attribute the version to.

Output is the API's JSON.

Options:
  -h, --help              Show this help message`);
}

function usageError(message: string, usage: string): void {
  console.error(`Error: ${message}`);
  console.error(`Usage: ${usage}`);
  markCommandFailed();
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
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
    const { values, positionals } = parseArgs({
      args: args.slice(1),
      options: {
        issue: { type: "string" },
        "patch-file": { type: "string" },
        "remediation-id": { type: "string" },
      },
      allowPositionals: true,
    });
    const id = positionals[0];
    let result: unknown;

    if (sub === "list" || sub === "request") {
      if (!id) {
        return usageError(
          "issue ID is required",
          `pensar remediations ${sub} <issueId>`,
        );
      }
      result =
        sub === "list"
          ? await listRemediations(id)
          : await requestRemediation(id);
    } else if (sub === "get") {
      if (Boolean(id) === Boolean(values.issue)) {
        return usageError(
          "give a remediation ID or --issue <issueId>, not both",
          "pensar remediations get <remediationId> | --issue <issueId>",
        );
      }
      result = values.issue
        ? await getCurrentRemediation(values.issue)
        : await getRemediation(id as string);
    } else if (sub === "handoff") {
      if (!id) {
        return usageError(
          "issue ID is required",
          "pensar remediations handoff <issueId> [--remediation-id <id>]",
        );
      }
      result = await getRemediationHandoff(id, {
        remediationId: values["remediation-id"],
      });
    } else if (sub === "refine") {
      const file = values["patch-file"];
      if (!id || !file) {
        return usageError(
          "remediation ID and --patch-file are required",
          "pensar remediations refine <remediationId> --patch-file <file|->",
        );
      }
      const patch =
        file === "-" ? await text(process.stdin) : await readFile(file, "utf8");
      if (!patch.trim()) {
        return usageError(
          "the patch is empty",
          "pensar remediations refine <remediationId> --patch-file <file|->",
        );
      }
      result = await refineRemediation(id, patch);
    } else {
      console.error(`Error: unknown subcommand "${sub}"`);
      showHelp();
      return markCommandFailed();
    }

    console.log(JSON.stringify(result, null, 2));
  } catch (err) {
    console.error(
      `\nError: ${err instanceof Error ? err.message : String(err)}`,
    );
    return markCommandFailed();
  }
}

await main();
