#!/usr/bin/env bun

/**
 * pensar topology — Read and edit the workspace system topology (the recon map).
 *
 * Usage:
 *   pensar topology show [options]            List records, or render the map
 *   pensar topology get <id> [--versions]     Show a record
 *   pensar topology edit [id] --file <json>   Update a record, or create one without an id
 *   pensar topology exclude <id> --reason R   Take a record out of the map and testing
 *   pensar topology restore <id> <version>    Restore an earlier version
 */

import { readFile } from "node:fs/promises";
import { parseArgs } from "node:util";
import {
  createTopologyRecord,
  excludeTopologyRecord,
  getTopologyRecord,
  listTopology,
  restoreTopologyVersion,
  updateTopologyRecord,
} from "../core/api";
import { markCommandFailed } from "./command-exit";

function showHelp(): void {
  console.log(`pensar topology — Read and edit the workspace system topology

All commands operate on the selected workspace (set via \`pensar login\`).

Usage:
  pensar topology show [options]             List records, or render the map
  pensar topology get <id> [--versions]      Show a record, with its version history
  pensar topology edit <id> --file <json>    Update a record; only fields in the file change
  pensar topology edit --file <json>         Create a record from the file
  pensar topology exclude <id> --reason <t>  Take a record out of the map and out of testing
  pensar topology restore <id> <version>     Restore an earlier version of a record

show options:
  --kind <type>              Record type (alias: --record-type)
  --boundary <id>            Only records in this boundary
  --app <id>                 Only records of this application
  --format mermaid           Print the map as a Mermaid diagram
  --limit <n>                Page size
  --cursor <cursor>          Continue from a previous page's nextCursor

Options:
  -h, --help                 Show this help message`);
}

async function readJsonObject(file: string): Promise<Record<string, unknown>> {
  const parsed: unknown = JSON.parse(await readFile(file, "utf8"));
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed))
    throw new Error(`${file} must contain a JSON object`);
  return parsed as Record<string, unknown>;
}

const print = (value: unknown) => console.log(JSON.stringify(value, null, 2));

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const sub = args[0];
  if (!sub || sub === "--help" || sub === "-h" || sub === "help") {
    showHelp();
    return;
  }

  try {
    const { values, positionals } = parseArgs({
      args: args.slice(1),
      options: {
        kind: { type: "string" },
        "record-type": { type: "string" },
        boundary: { type: "string" },
        app: { type: "string" },
        format: { type: "string" },
        limit: { type: "string" },
        cursor: { type: "string" },
        versions: { type: "boolean" },
        file: { type: "string" },
        reason: { type: "string" },
        help: { type: "boolean", short: "h" },
      },
      strict: true,
      allowPositionals: true,
    });
    if (values.help) {
      showHelp();
      return;
    }
    const [id, version] = positionals;
    const need = (value: string | undefined, what: string, usage: string) => {
      if (value) return value;
      throw new Error(`${what} is required\nUsage: pensar topology ${usage}`);
    };

    if (sub === "show") {
      if (values.format !== undefined && values.format !== "mermaid")
        throw new Error('--format must be "mermaid"');
      const limit =
        values.limit === undefined ? undefined : Number(values.limit);
      if (limit !== undefined && !Number.isInteger(limit))
        throw new Error(`--limit must be an integer (got "${values.limit}")`);
      const result = await listTopology({
        recordType: values.kind ?? values["record-type"],
        boundary: values.boundary,
        applicationId: values.app,
        cursor: values.cursor,
        limit,
        format: values.format,
      });
      const diagram = (result as { mermaid?: unknown }).mermaid;
      if (values.format === "mermaid" && typeof diagram === "string")
        console.log(diagram);
      else print(result);
    } else if (sub === "get") {
      print(
        await getTopologyRecord(
          need(id, "record ID", "get <id> [--versions]"),
          {
            includeVersions: values.versions,
          },
        ),
      );
    } else if (sub === "edit") {
      const file = need(values.file, "--file", "edit [id] --file <json>");
      const body = await readJsonObject(file);
      print(
        id
          ? await updateTopologyRecord(id, body)
          : await createTopologyRecord(body),
      );
    } else if (sub === "exclude") {
      print(
        await excludeTopologyRecord(
          need(id, "record ID", "exclude <id> --reason <text>"),
          need(values.reason, "--reason", "exclude <id> --reason <text>"),
        ),
      );
    } else if (sub === "restore") {
      const v = Number(need(version, "version", "restore <id> <version>"));
      if (!Number.isInteger(v) || v < 1)
        throw new Error(
          `version must be a positive integer (got "${version}")`,
        );
      print(
        await restoreTopologyVersion(
          need(id, "record ID", "restore <id> <version>"),
          v,
        ),
      );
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
