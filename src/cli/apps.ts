#!/usr/bin/env bun

/**
 * pensar apps — Manage the workspace attack surface.
 *
 * All commands operate on the selected workspace (set via `pensar login`).
 *
 * Usage:
 *   pensar apps                                             List apps
 *   pensar apps get <appId>                                 Show app details
 *   pensar apps create --name N --description D [opts]      Create an app
 *   pensar apps update <appId> [opts]                       Update app fields
 *   pensar apps delete <appId>                              Delete an app
 *   pensar apps domains                                     List domains
 *   pensar apps domain-create <domain>                      Create a domain
 *   pensar apps endpoints <appId> [filters]                 List endpoints
 *   pensar apps endpoint <endpointId>                       Show endpoint
 *   pensar apps endpoint-create <appId> --endpoint E ...    Create endpoint
 *   pensar apps endpoint-update <endpointId> [opts]         Update endpoint
 *   pensar apps endpoint-delete <endpointId>                Delete endpoint
 */

import { readFile } from "node:fs/promises";
import { parseArgs } from "node:util";
import {
  type ApplicationType,
  type CreateAppInput,
  type CreateEndpointInput,
  createApp,
  createDomain,
  createEndpoint,
  deleteApp,
  deleteEndpoint,
  ENDPOINT_TRANSPORTS,
  type EndpointTransport,
  type EndpointType,
  getApp,
  getEndpoint,
  listApps,
  listDomains,
  listEndpoints,
  searchApps,
  searchEndpoints,
  type UpdateAppInput,
  type UpdateEndpointInput,
  updateApp,
  updateEndpoint,
} from "../core/api";
import {
  type ComponentThreatFields,
  createComponentThreat,
  deleteComponentThreat,
  listComponents,
  listComponentThreats,
  updateComponentThreat,
} from "../core/api/apps";
import { markCommandFailed } from "./command-exit";

const APPLICATION_TYPES: ApplicationType[] = [
  "ui",
  "api-service",
  "web-application",
  "full-stack",
  "domain",
  "subdomain",
  "database",
  "cloud-resource",
  "storage",
];

const ENDPOINT_TYPES: EndpointType[] = [
  "api-endpoint",
  "web-endpoint",
  "auth-endpoint",
  "database",
  "file-storage",
  "asset",
];

function getFlag(flag: string, argv: string[]): string | undefined {
  const idx = argv.indexOf(flag);
  return idx !== -1 && idx + 1 < argv.length ? argv[idx + 1] : undefined;
}

function getAllFlags(flag: string, argv: string[]): string[] {
  const values: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const next = argv[i + 1];
    if (argv[i] === flag && next !== undefined) {
      values.push(next);
    }
  }
  return values;
}

function hasFlag(flag: string, argv: string[]): boolean {
  return argv.includes(flag);
}

function parseAppType(value: string | undefined): ApplicationType | undefined {
  if (value === undefined) return undefined;
  if (!APPLICATION_TYPES.includes(value as ApplicationType)) {
    throw new Error(
      `Invalid --type "${value}". Must be one of: ${APPLICATION_TYPES.join(", ")}`,
    );
  }
  return value as ApplicationType;
}

function parseEndpointType(
  value: string | undefined,
): EndpointType | undefined {
  if (value === undefined) return undefined;
  if (!ENDPOINT_TYPES.includes(value as EndpointType)) {
    throw new Error(
      `Invalid --type "${value}". Must be one of: ${ENDPOINT_TYPES.join(", ")}`,
    );
  }
  return value as EndpointType;
}

function parseTransport(
  value: string | undefined,
): EndpointTransport | undefined {
  if (value === undefined) return undefined;
  if (!ENDPOINT_TRANSPORTS.includes(value as EndpointTransport)) {
    throw new Error(
      `Invalid --transport "${value}". Must be one of: ${ENDPOINT_TRANSPORTS.join(", ")}`,
    );
  }
  return value as EndpointTransport;
}

function parseInteger(
  flag: string,
  value: string | undefined,
): number | undefined {
  if (value === undefined) return undefined;
  const n = Number(value);
  if (!Number.isFinite(n) || !Number.isInteger(n)) {
    throw new Error(`${flag} must be an integer (got "${value}")`);
  }
  return n;
}

function parseNumber(
  flag: string,
  value: string | undefined,
): number | undefined {
  if (value === undefined) return undefined;
  const n = Number(value);
  if (!Number.isFinite(n)) {
    throw new Error(`${flag} must be a number (got "${value}")`);
  }
  return n;
}

function showHelp(): void {
  console.log(`pensar apps — Manage the workspace attack surface

All commands operate on the selected workspace (set via \`pensar login\`).

Usage:
  pensar apps                                              List apps in the workspace
  pensar apps get <appId>                                  Show app details
  pensar apps create [options]                             Create an app
  pensar apps update <appId> [options]                     Update an app
  pensar apps delete <appId>                               Delete an app
  pensar apps domains                                      List workspace domains
  pensar apps domain-create <domain>                       Create/resolve a domain
  pensar apps endpoints <appId> [filters]                  List endpoints
  pensar apps endpoint <endpointId>                        Show endpoint details
  pensar apps endpoint-create <appId> [options]            Create an endpoint
  pensar apps endpoint-update <endpointId> [options]       Update an endpoint
  pensar apps endpoint-delete <endpointId>                 Delete an endpoint
  pensar apps components                                   List system map components
  pensar apps threats <componentId>                        List component threats
  pensar apps threat-create <componentId> --file <json>    Add a threat
  pensar apps threat-update <componentId> <threatId> --file <json>
  pensar apps threat-delete <componentId> <threatId>
  pensar apps search <query> [options]                     Substring-search apps
  pensar apps search-endpoints <query> [options]           Substring-search endpoints

App fields (create requires --name and --description):
  --name <text>                Application name
  --description <text>         Application description
  --type <type>                One of: ${APPLICATION_TYPES.join(", ")}
  --framework <text>           Framework / runtime hint
  --domain <id>                Linked domain UUID (see "apps domains")
  --disallowed-actions <text>  Free-form disallowed actions notes

Domains:
  API-created domains are canonicalized and created idempotently by Console.
  They stay unverified and do not start reconnaissance.

List pagination (for "apps" and "endpoints <appId>"):
  --limit <n>                  Page size (default 100, max 200)
  --offset <n>                 Page offset (default 0)
  Responses include { ..., hasMore, limit, offset }; iterate by
  incrementing --offset by --limit until hasMore is false.

Endpoint filters (for "endpoints"):
  --type <type>                One of: ${ENDPOINT_TYPES.join(", ")}
  --min-risk <score>           Minimum risk score (0–10)

Search options (scoped to the workspace):
  --app <id>                   search-endpoints only: scope to a single app
  --type <type>                Filter by application or endpoint type
  --min-risk <score>           Endpoint search only: minimum risk score
  --auth-required              Endpoint search only: only auth-required endpoints
  --no-auth-required           Endpoint search only: only public endpoints
  --limit <n>                  Page size (default 50, max 200)
  --offset <n>                 Page offset

Endpoint fields (create requires --endpoint and --description):
  --app <id>                   endpoint-update only: move the endpoint to a
                               different application (UUID) in the workspace
  --endpoint <text>            Endpoint path / URL / route
  --description <text>         Endpoint description
  --type <type>                One of: ${ENDPOINT_TYPES.join(", ")}
  --transport <transport>      One of: ${ENDPOINT_TRANSPORTS.join(", ")}
                               (defaults to http when omitted)
  --location <text>            Source file (whitebox)
  --start-line <n>             Start line number
  --end-line <n>               End line number
  --objective <text>           Repeatable: testing objective for the endpoint
  --auth-required              Mark endpoint as authentication-required
  --no-auth-required           Mark endpoint as not requiring auth
  --auth-details <text>        Free-form auth details
  --business-logic <text>      Business-logic notes
  --threat-model <text>        Per-endpoint threat model notes

Options:
  -h, --help                   Show this help message`);
}

function parseAppCreateOptions(argv: string[]): CreateAppInput {
  const name = getFlag("--name", argv);
  const description = getFlag("--description", argv);
  if (!name) throw new Error("--name is required");
  if (description === undefined) throw new Error("--description is required");

  const type = parseAppType(getFlag("--type", argv));
  const framework = getFlag("--framework", argv);
  const domainId = getFlag("--domain", argv);
  const disallowedActions = getFlag("--disallowed-actions", argv);

  return {
    name,
    description,
    ...(type !== undefined ? { type } : {}),
    ...(framework !== undefined ? { framework } : {}),
    ...(domainId !== undefined ? { domainId } : {}),
    ...(disallowedActions !== undefined ? { disallowedActions } : {}),
  };
}

function parseAppUpdateOptions(argv: string[]): UpdateAppInput {
  const update: UpdateAppInput = {};
  const name = getFlag("--name", argv);
  if (name !== undefined) update.name = name;
  const description = getFlag("--description", argv);
  if (description !== undefined) update.description = description;
  const type = parseAppType(getFlag("--type", argv));
  if (type !== undefined) update.type = type;
  const framework = getFlag("--framework", argv);
  if (framework !== undefined) update.framework = framework;
  const domain = getFlag("--domain", argv);
  if (domain !== undefined) update.domainId = domain;
  const disallowed = getFlag("--disallowed-actions", argv);
  if (disallowed !== undefined) update.disallowedActions = disallowed;
  return update;
}

function parseAuthenticationRequiredFlag(
  argv: string[],
): { required: boolean; details?: string } | undefined {
  const yes = hasFlag("--auth-required", argv);
  const no = hasFlag("--no-auth-required", argv);
  const details = getFlag("--auth-details", argv);
  if (!yes && !no && details === undefined) return undefined;
  if (yes && no) {
    throw new Error(
      "--auth-required and --no-auth-required are mutually exclusive",
    );
  }
  return {
    required: yes,
    ...(details !== undefined ? { details } : {}),
  };
}

function parseEndpointCreateOptions(argv: string[]): CreateEndpointInput {
  const endpoint = getFlag("--endpoint", argv);
  const description = getFlag("--description", argv);
  if (!endpoint) throw new Error("--endpoint is required");
  if (description === undefined) throw new Error("--description is required");

  const type = parseEndpointType(getFlag("--type", argv));
  const transport = parseTransport(getFlag("--transport", argv));
  const location = getFlag("--location", argv);
  const startLineNumber = parseInteger(
    "--start-line",
    getFlag("--start-line", argv),
  );
  const endLineNumber = parseInteger("--end-line", getFlag("--end-line", argv));
  const objectives = getAllFlags("--objective", argv);
  const authenticationRequired = parseAuthenticationRequiredFlag(argv);
  const businessLogic = getFlag("--business-logic", argv);
  const threatModel = getFlag("--threat-model", argv);

  return {
    endpoint,
    description,
    ...(type !== undefined ? { type } : {}),
    ...(transport !== undefined ? { transport } : {}),
    ...(location !== undefined ? { location } : {}),
    ...(startLineNumber !== undefined ? { startLineNumber } : {}),
    ...(endLineNumber !== undefined ? { endLineNumber } : {}),
    ...(objectives.length > 0 ? { objectives } : {}),
    ...(authenticationRequired !== undefined ? { authenticationRequired } : {}),
    ...(businessLogic !== undefined ? { businessLogic } : {}),
    ...(threatModel !== undefined ? { threatModel } : {}),
  };
}

function parseEndpointUpdateOptions(argv: string[]): UpdateEndpointInput {
  const update: UpdateEndpointInput = {};
  const applicationId = getFlag("--app", argv);
  if (applicationId !== undefined) update.applicationId = applicationId;
  const endpoint = getFlag("--endpoint", argv);
  if (endpoint !== undefined) update.endpoint = endpoint;
  const description = getFlag("--description", argv);
  if (description !== undefined) update.description = description;
  const type = parseEndpointType(getFlag("--type", argv));
  if (type !== undefined) update.type = type;
  const transport = parseTransport(getFlag("--transport", argv));
  if (transport !== undefined) update.transport = transport;
  const location = getFlag("--location", argv);
  if (location !== undefined) update.location = location;
  const startLine = parseInteger("--start-line", getFlag("--start-line", argv));
  if (startLine !== undefined) update.startLineNumber = startLine;
  const endLine = parseInteger("--end-line", getFlag("--end-line", argv));
  if (endLine !== undefined) update.endLineNumber = endLine;
  const objectives = getAllFlags("--objective", argv);
  if (objectives.length > 0) update.objectives = objectives;
  const auth = parseAuthenticationRequiredFlag(argv);
  if (auth !== undefined) update.authenticationRequired = auth;
  const businessLogic = getFlag("--business-logic", argv);
  if (businessLogic !== undefined) update.businessLogic = businessLogic;
  const threatModel = getFlag("--threat-model", argv);
  if (threatModel !== undefined) update.threatModel = threatModel;
  return update;
}

async function readThreatFields(
  path: string | undefined,
): Promise<ComponentThreatFields> {
  if (!path) throw new Error("--file <json> is required");
  const content = await readFile(path, "utf8");
  let value: unknown;
  try {
    value = JSON.parse(content);
  } catch {
    throw new Error("Threat file must contain valid JSON");
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error("Threat file must contain a JSON object");
  }
  return value as ComponentThreatFields;
}

type ComponentThreatCommand =
  | "components"
  | "threats"
  | "threat-create"
  | "threat-update"
  | "threat-delete";

async function runComponentThreats(
  command: ComponentThreatCommand,
  args: string[],
) {
  const writesFields =
    command === "threat-create" || command === "threat-update";
  const { positionals, values } = parseArgs({
    args,
    allowPositionals: true,
    options: { file: { type: "string" } },
  });
  if (!writesFields && values.file !== undefined) {
    throw new Error(
      "--file is only supported for threat-create and threat-update",
    );
  }
  const [componentId, threatId] = positionals;
  const needsThreat =
    command === "threat-update" || command === "threat-delete";
  const count = command === "components" ? 0 : needsThreat ? 2 : 1;
  if (positionals.length !== count || positionals.some((id) => !id.trim())) {
    const suffix =
      command === "components"
        ? ""
        : ` <componentId>${needsThreat ? " <threatId>" : ""}${writesFields ? " --file <json>" : ""}`;
    throw new Error(`Usage: pensar apps ${command}${suffix}`);
  }
  switch (command) {
    case "components":
      return listComponents();
    case "threats":
      return listComponentThreats(componentId);
    case "threat-create":
      return createComponentThreat(
        componentId,
        await readThreatFields(values.file),
      );
    case "threat-update":
      return updateComponentThreat(
        componentId,
        threatId,
        await readThreatFields(values.file),
      );
    case "threat-delete":
      return deleteComponentThreat(componentId, threatId);
  }
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const sub = args[0];

  if (sub === "--help" || sub === "-h" || sub === "help") {
    showHelp();
    return;
  }

  try {
    if (sub === "get") {
      const appId = args[1];
      if (!appId) {
        console.error("Error: app ID is required");
        console.error("Usage: pensar apps get <appId>");
        return markCommandFailed();
      }
      const app = await getApp(appId);
      console.log(JSON.stringify(app, null, 2));
    } else if (sub === "create") {
      const opts = parseAppCreateOptions(args);
      const result = await createApp(opts);
      console.log(JSON.stringify(result, null, 2));
    } else if (sub === "update") {
      const appId = args[1];
      if (!appId) {
        console.error("Error: app ID is required");
        console.error("Usage: pensar apps update <appId> [options]");
        return markCommandFailed();
      }
      const opts = parseAppUpdateOptions(args);
      const result = await updateApp(appId, opts);
      console.log(JSON.stringify(result, null, 2));
    } else if (sub === "delete") {
      const appId = args[1];
      if (!appId) {
        console.error("Error: app ID is required");
        console.error("Usage: pensar apps delete <appId>");
        return markCommandFailed();
      }
      const result = await deleteApp(appId);
      console.log(JSON.stringify(result, null, 2));
    } else if (sub === "domains") {
      const result = await listDomains();
      console.log(JSON.stringify(result, null, 2));
    } else if (sub === "domain-create") {
      const url = args[1];
      if (!url) {
        console.error("Error: domain is required");
        console.error("Usage: pensar apps domain-create <domain>");
        return markCommandFailed();
      }
      const result = await createDomain({ url });
      console.log(JSON.stringify(result, null, 2));
    } else if (sub === "endpoints") {
      const appId = args[1];
      if (!appId) {
        console.error("Error: app ID is required");
        console.error("Usage: pensar apps endpoints <appId> [filters]");
        return markCommandFailed();
      }
      const type = parseEndpointType(getFlag("--type", args));
      const minRiskScore = parseNumber(
        "--min-risk",
        getFlag("--min-risk", args),
      );
      const limit = parseInteger("--limit", getFlag("--limit", args));
      const offset = parseInteger("--offset", getFlag("--offset", args));
      const filters = {
        ...(type !== undefined ? { type } : {}),
        ...(minRiskScore !== undefined ? { minRiskScore } : {}),
        ...(limit !== undefined ? { limit } : {}),
        ...(offset !== undefined ? { offset } : {}),
      };
      const result = await listEndpoints(appId, filters);
      console.log(JSON.stringify(result, null, 2));
    } else if (sub === "endpoint") {
      const endpointId = args[1];
      if (!endpointId) {
        console.error("Error: endpoint ID is required");
        console.error("Usage: pensar apps endpoint <endpointId>");
        return markCommandFailed();
      }
      const result = await getEndpoint(endpointId);
      console.log(JSON.stringify(result, null, 2));
    } else if (sub === "endpoint-create") {
      const appId = args[1];
      if (!appId) {
        console.error("Error: app ID is required");
        console.error(
          "Usage: pensar apps endpoint-create <appId> --endpoint E --description D",
        );
        return markCommandFailed();
      }
      const opts = parseEndpointCreateOptions(args);
      const result = await createEndpoint(appId, opts);
      console.log(JSON.stringify(result, null, 2));
    } else if (sub === "endpoint-update") {
      const endpointId = args[1];
      if (!endpointId) {
        console.error("Error: endpoint ID is required");
        console.error(
          "Usage: pensar apps endpoint-update <endpointId> [options]",
        );
        return markCommandFailed();
      }
      const opts = parseEndpointUpdateOptions(args);
      const result = await updateEndpoint(endpointId, opts);
      console.log(JSON.stringify(result, null, 2));
    } else if (sub === "endpoint-delete") {
      const endpointId = args[1];
      if (!endpointId) {
        console.error("Error: endpoint ID is required");
        console.error("Usage: pensar apps endpoint-delete <endpointId>");
        return markCommandFailed();
      }
      const result = await deleteEndpoint(endpointId);
      console.log(JSON.stringify(result, null, 2));
    } else if (
      sub === "components" ||
      sub === "threats" ||
      sub === "threat-create" ||
      sub === "threat-update" ||
      sub === "threat-delete"
    ) {
      const result = await runComponentThreats(sub, args.slice(1));
      console.log(JSON.stringify(result, null, 2));
    } else if (sub === "search") {
      const query = args[1];
      if (!query || query.startsWith("--")) {
        console.error("Error: search query is required");
        console.error("Usage: pensar apps search <query> [options]");
        return markCommandFailed();
      }
      const type = parseAppType(getFlag("--type", args));
      const limit = parseInteger("--limit", getFlag("--limit", args));
      const offset = parseInteger("--offset", getFlag("--offset", args));
      const result = await searchApps(query, {
        ...(type !== undefined ? { type } : {}),
        ...(limit !== undefined ? { limit } : {}),
        ...(offset !== undefined ? { offset } : {}),
      });
      console.log(JSON.stringify(result, null, 2));
    } else if (sub === "search-endpoints") {
      const query = args[1];
      if (!query || query.startsWith("--")) {
        console.error("Error: search query is required");
        console.error("Usage: pensar apps search-endpoints <query> [options]");
        return markCommandFailed();
      }
      const applicationId = getFlag("--app", args);
      const type = parseEndpointType(getFlag("--type", args));
      const minRiskScore = parseNumber(
        "--min-risk",
        getFlag("--min-risk", args),
      );
      const authRequired = hasFlag("--auth-required", args)
        ? true
        : hasFlag("--no-auth-required", args)
          ? false
          : undefined;
      const limit = parseInteger("--limit", getFlag("--limit", args));
      const offset = parseInteger("--offset", getFlag("--offset", args));
      const result = await searchEndpoints(query, {
        ...(applicationId !== undefined ? { applicationId } : {}),
        ...(type !== undefined ? { type } : {}),
        ...(minRiskScore !== undefined ? { minRiskScore } : {}),
        ...(authRequired !== undefined ? { authRequired } : {}),
        ...(limit !== undefined ? { limit } : {}),
        ...(offset !== undefined ? { offset } : {}),
      });
      console.log(JSON.stringify(result, null, 2));
    } else if (!sub || sub === "list" || sub.startsWith("--")) {
      // Default: list apps in the selected workspace.
      const limit = parseInteger("--limit", getFlag("--limit", args));
      const offset = parseInteger("--offset", getFlag("--offset", args));
      const result = await listApps({
        ...(limit !== undefined ? { limit } : {}),
        ...(offset !== undefined ? { offset } : {}),
      });
      console.log(JSON.stringify(result, null, 2));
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
