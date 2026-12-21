#!/usr/bin/env bun

/**
 * Pensar - AI-Powered Penetration Testing CLI
 *
 * Unified entry point for standalone binary compilation.
 */

import { resolve } from "node:path";
import { config as loadEnv } from "dotenv";
import packageJson from "../package.json";
import type { AIModel } from "./core/ai";
import { setCurrentCommand } from "./core/api/clientIdentity";
import { resolveCliLogLevel } from "./core/cli/logLevelArgs";
import {
  mcpLaunchArgs,
  parseMcpFlags,
  withoutMcpFlags,
} from "./core/cli/mcpFlags";
import { stripObfuscateFlags } from "./core/cli/obfuscateArgs";
import { flagIsSet, readOptionValues } from "./core/cli/optionValues";
import {
  assertSupportedPentestOptions,
  resolvePentestMode,
} from "./core/cli/pentestMode";
import { parseTuiArgs } from "./core/cli/tuiArgs";
import type { AgentEventBus } from "./core/eventBus";
import { getCurrentVersion, upgrade } from "./core/installation";
import {
  createHerdrReporter,
  type HerdrReport,
  type HerdrState,
} from "./core/integrations/herdr";
import {
  isOtelSdkDisabled,
  resolveTracesEndpoint,
} from "./core/observability/runtime-config";
import type { SessionInfo } from "./core/session";
import {
  combinePromptParts,
  resolveFlagValue,
  resolveThreatModelPrompt,
} from "./tui/utils/command-flags";

const args = process.argv.slice(2);
const version = packageJson.version;

// Detect global --obfuscate flag and propagate to the TUI via env so the
// flag works regardless of where it appears in argv. The flag is stripped
// before any per-command parsing so it never collides with subcommand args.
if (stripObfuscateFlags(args)) {
  process.env.PENSAR_OBFUSCATE = "1";
}

// Resolve diagnostic log level from CLI flags early, before any subsystem logs.
// (resolveCliLogLevel strips the flags from `args` in place.) Export
// PENSAR_LOG_LEVEL so child processes inherit the resolved level.
{
  const { level, invalid } = resolveCliLogLevel(args);
  if (invalid !== undefined) {
    // Always-visible (not gated by the log threshold): the flag was rejected.
    // We continue at the shorthand/default level rather than abort.
    console.error(
      `Ignoring invalid --log-level "${invalid}" (expected DEBUG|INFO|WARN|ERROR|SILENT)`,
    );
  }
  if (level) {
    process.env.PENSAR_LOG_LEVEL = level;
  }
}

// Resolve the subcommand AFTER global flags (--obfuscate, --log-level, etc.)
// are stripped, so `pensar --verbose pentest` still routes to `pentest`.
const command = args[0];

loadEnv({ quiet: true });

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// An empty value is still a value: `--output ""` must never select the default.
function getArg(flag: string, argv = args): string | undefined {
  return readOptions(flag, argv)[0];
}

function getArgRequired(flag: string, argv = args): string {
  const val = getArg(flag, argv);
  if (!val) {
    console.error(`Error: ${flag} is required`);
    process.exit(1);
  }
  return val;
}

function hasFlag(flag: string, argv = args): boolean {
  return flagIsSet(argv, flag);
}

/** The run's MCP connectors, or an exit with the config error before anything starts. */
async function openMcpConnectorsOrExit() {
  const { openCliMcpConnectors } = await import("./core/cli/mcp");
  try {
    const mcp = await openCliMcpConnectors(parseMcpFlags(args));
    cliMcpProvider = mcp?.provider;
    return mcp;
  } catch (error) {
    console.error(`Error: ${(error as Error).message}`);
    process.exit(1);
  }
}

function getAllArgs(flag: string, argv = args): string[] {
  return readOptions(flag, argv).filter(Boolean);
}

function readOptions(flag: string, argv: readonly string[]): string[] {
  try {
    return readOptionValues(argv, flag);
  } catch (error) {
    console.error(`Error: ${(error as Error).message}`);
    process.exit(1);
  }
}

function nativeRolloutEvidenceOutput(): string | undefined {
  if (!hasFlag("--native-rollout-evidence")) return undefined;
  return resolve(getArgRequired("--native-rollout-evidence"));
}

function attachCliAgentStreamListeners(bus: AgentEventBus): void {
  bus.on("text-delta", (d) => process.stdout.write(d.text));
  bus.on("tool-call-complete", (d) => console.log(`\n→ ${d.toolName}`));
  bus.on("tool-result", (d) => console.log(`✓ ${d.toolName} completed`));
  bus.on("error", (d) => console.error("Error:", d.error));
}

async function createInstrumentedBus(
  session: SessionInfo,
  model: AIModel,
): Promise<{ bus: AgentEventBus; cleanup: () => Promise<void> }> {
  const { AgentEventBus } = await import("./core/eventBus");
  headlessHerdrSession = {
    id: session.id,
    resumeArgv: [
      "pensar",
      "--resume",
      session.id,
      "--model",
      model,
      ...(process.env.PENSAR_OBFUSCATE === "1" ? ["--obfuscate"] : []),
      ...mcpLaunchArgs(parseMcpFlags(args)),
    ],
  };
  reportHerdrState("working");
  const bus = new AgentEventBus();
  attachCliAgentStreamListeners(bus);
  const { attachWandbToEventBus } = await import(
    "./core/integrations/wandb/upload"
  );
  const wandbCleanup = await attachWandbToEventBus(session, bus).catch((e) => {
    console.warn("[wandb] Tracing disabled:", (e as Error).message);
    return null;
  });
  return { bus, cleanup: async () => wandbCleanup?.() };
}

function reportHerdrState(state: HerdrState): void {
  headlessHerdr?.report({ state, session: headlessHerdrSession });
}

// Returns the merged headers (global defaults < file < CLI flags), or
// `undefined` to let `sessions.create` snapshot the global defaults.
async function resolveCliHeaders(): Promise<
  Record<string, string> | undefined
> {
  const headerArgs = getAllArgs("--header");
  const headersFromArg = getArg("--headers-from");
  const noGlobal = hasFlag("--no-global-headers");

  if (headerArgs.length === 0 && !headersFromArg && !noGlobal) {
    return undefined;
  }

  const { parseHeaderLine, parseHeadersFromFile, formatParseError } =
    await import("./core/http/parse");
  const merged: Record<string, string> = {};

  if (!noGlobal) {
    const { config: appConfig } = await import("./core/config");
    const cfg = await appConfig.get();
    if (cfg.defaultHeaders) {
      Object.assign(merged, cfg.defaultHeaders);
    }
  }

  if (headersFromArg) {
    const parsed = await parseHeadersFromFile(headersFromArg);
    if (!parsed.ok) {
      for (const err of parsed.error) {
        console.error(`--headers-from error:\n${formatParseError(err)}`);
      }
      process.exit(1);
    }
    for (const entry of parsed.value) {
      merged[entry.name] = entry.value;
    }
  }

  for (const arg of headerArgs) {
    const parsed = parseHeaderLine(arg);
    if (!parsed.ok) {
      console.error(
        `--header "${arg}" rejected:\n${formatParseError(parsed.error)}`,
      );
      process.exit(1);
    }
    merged[parsed.value.name] = parsed.value.value;
  }

  return merged;
}

/**
 * Resolve the AI model from --model flag or configured provider default.
 * Errors clearly if no provider is configured instead of silently picking
 * a model that will fail at the API call level.
 */
async function resolveCliModel(): Promise<AIModel> {
  const { resolveExplicitCliModel } = await import("./core/cli/model");
  const { config: appConfig } = await import("./core/config");
  const { getDefaultModelForConfig } = await import("./core/providers/utils");
  const pensarConfig = await appConfig.get();
  const explicit = resolveExplicitCliModel({
    model: getArg("--model"),
    provider: getArg("--model-provider"),
    customProviders: pensarConfig.customProviders,
    hoonifyModels: pensarConfig.hoonifyModels,
    ollama: pensarConfig.ollama,
    hoonifyCatalogError: pensarConfig.hoonifyCatalogError,
    basetenCatalogError: pensarConfig.basetenCatalogError,
  });
  if (explicit) return explicit;
  const defaultModel = getDefaultModelForConfig(pensarConfig);

  if (!defaultModel) {
    if (pensarConfig.hoonifyCatalogError)
      throw new Error(pensarConfig.hoonifyCatalogError);
    if (pensarConfig.basetenCatalogError)
      throw new Error(pensarConfig.basetenCatalogError);
    console.error(
      "Error: No AI provider configured. Set one of:\n" +
        "  PENSAR_API_KEY     — Pensar Console (recommended)\n" +
        "  ANTHROPIC_API_KEY  — Anthropic direct\n" +
        "  OPENAI_API_KEY     — OpenAI\n" +
        "  OPENROUTER_API_KEY — OpenRouter\n" +
        "  CONCENTRATE_API_KEY — Concentrate\n" +
        "  INFERENCE_API_KEY  — Inference.net\n" +
        "  HOONIFY_API_KEY    — Hoonify\n" +
        "  BASETEN_API_KEY    — Baseten\n" +
        "  APEX_CUSTOM_PROVIDERS — Custom OpenAI-compatible providers (JSON)\n" +
        "\nOr start Ollama with a local model installed.\n" +
        "\nOr run 'pensar login' to connect to Pensar Console.",
    );
    process.exit(1);
  }

  resolveExplicitCliModel({
    model: defaultModel.id,
    customProviders: pensarConfig.customProviders,
    hoonifyModels: pensarConfig.hoonifyModels,
    ollama: pensarConfig.ollama,
    hoonifyCatalogError: pensarConfig.hoonifyCatalogError,
    basetenCatalogError: pensarConfig.basetenCatalogError,
  });
  return defaultModel.id;
}

// ---------------------------------------------------------------------------
// Help
// ---------------------------------------------------------------------------

function showHelp() {
  console.log(`Pensar - AI-Powered Penetration Testing CLI

Usage:
  pensar                             Launch the TUI
  pensar --resume <session-id>        Reopen a saved session in the TUI
  pensar -p <prompt>                 Start an operator session with a prompt
  pensar pentest [options]            Run a full pentest orchestration
  pensar targeted-pentest [options]   Run a targeted pentest on a single target
  pensar threat-model [options]       Generate application-centric threat model
  pensar login                        Connect to Pensar Console
  pensar uninstall                    Uninstall Pensar (keeps sessions, memories, skills)
  pensar apps                         Manage the attack surface (apps & endpoints)
  pensar pentests                     List and manage pentests
  pensar topology                     Read and edit the system topology
  pensar agent-runs                   Record and inspect local agent runs
  pensar targets                      List pentest targets and view their agent logs
  pensar incidents                    Read incidents and record decisions
  pensar issues                       List and manage security issues
  pensar fixes                        View security fixes
  pensar remediations                 Read, request and refine remediations
  pensar knowledge                    Read and edit the workspace knowledge base
  pensar logs                         View agent execution logs
  pensar config headers               Manage global default HTTP headers
  pensar export-trajectory            Convert saved rollout evidence to ATIF
  pensar upgrade                      Update pensar to the latest version
  pensar doctor                       Check dependencies and install missing tools
  pensar help                         Show this help message
  pensar version                      Show version number

resume options:
  --model <model>            Restore the session with this model

operator options (-p):
  -p, --prompt <text|@file>  (required) Prompt for the operator agent
  --default-v2             Use the experimental adaptive operator harness
  --external-findings      Return findings without Apex's in-run finding judge
  -s, --system <text|@file>  Override the default system prompt
  --target <url>             Target URL / domain / IP
  --model <model>            AI model (default: auto-selected from configured provider)
  --header "Name: Value"     Custom HTTP header (repeatable)
  --headers-from <file>      Load headers from a JSON object or Name:Value file
  --no-global-headers        Skip the global defaultHeaders snapshot
  --native-rollout-evidence <directory>
                             Capture this invocation's model-boundary evidence
  --mcp-config <file>        MCP servers to use instead of ~/.pensar/mcp.json
  --no-mcp                   Use no MCP servers

pentest options:
  --target <url>           (required) Target URL / domain / IP
  --cwd <path>             Source code path — enables whitebox attack surface
  --mode <mode>            Pentest mode: exfil (pivoting & flag extraction)
  --model <model>          AI model (default: auto-selected from configured provider)
  --task-driven             Enable task-driven architecture (experimental)
  --external-findings      Return findings without Apex's in-run finding judge
  --prompt <text|@file>    Guidance for the pentest agent (inline text or @filepath)
  --threat-model <text|@file>  Threat model to guide the pentest (inline or @filepath)
  --header "Name: Value"   Custom HTTP header (repeatable)
  --headers-from <file>    Load headers from a JSON object or Name:Value file
  --no-global-headers      Skip the global defaultHeaders snapshot
  --native-rollout-evidence <directory>
                           Capture this invocation's model-boundary evidence
  --mcp-config <file>      MCP servers to use instead of ~/.pensar/mcp.json
  --no-mcp                 Use no MCP servers

targeted-pentest options:
  --target <url>          (required) Target URL / domain / IP
  --objective <text>      (required, repeatable) Testing objective
  --model <model>         AI model (default: auto-selected from configured provider)
  --header "Name: Value"  Custom HTTP header (repeatable)
  --headers-from <file>   Load headers from a JSON object or Name:Value file
  --no-global-headers     Skip the global defaultHeaders snapshot
  --native-rollout-evidence <directory>
                          Capture this invocation's model-boundary evidence
  --mcp-config <file>     MCP servers to use instead of ~/.pensar/mcp.json
  --no-mcp                Use no MCP servers

threat-model options:
  --output, -o <path>  Output file path (default: ./threat-model.md)
  --model <model>      AI model (default: auto-selected from configured provider)

export-trajectory options:
  --input <path>   Version 1 export request with saved evidence paths and digests
  --output <path>  Fresh output directory; existing paths are never overwritten

Global options:
  --effort <level>       Reasoning effort or default (headless commands)
  --extended-thinking   Enable thinking (headless commands)
  --no-extended-thinking Disable thinking where supported (headless commands)
  --model-provider <id>  Hoonify or custom provider for --model (headless commands)
  -h, --help         Show this help message
  -v, --version      Show version number
  --log-level <lvl>  Diagnostic log level: debug|info|warn|error|silent
  --verbose          Shorthand for --log-level debug
  --quiet            Shorthand for --log-level warn
  --obfuscate        Run the TUI in obfuscation mode — redacts hostnames,
                     IPs, UUIDs, emails, paths, tokens, and apparent
                     company names so screenshots are safe to share.

Ollama (local inference):
  Start Ollama and select an auto-discovered model in /models. No API key needed.
  Use --model-provider ollama --model <model-name> or --model ollama:<model-name>.
  Set OLLAMA_HOST to use a different Ollama server.

Hoonify inference:
  Set HOONIFY_API_KEY, then use --model-provider hoonify --model <catalog-model-id>
  or --model hoonify:<catalog-model-id>. Models are discovered from Hoonify.

Custom inference:
  Configure customProviders in ~/.pensar/config.json or set APEX_CUSTOM_PROVIDERS
  to the equivalent JSON object. API keys are read from each provider's apiKeyEnv.
  Use --model-provider <id> --model <model>, or --model custom:<id>:<model>.
`);
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

async function runPentest() {
  if (hasFlag("--default-v2")) {
    throw new Error(
      "Use -p <prompt> --default-v2 to run the adaptive operator directly",
    );
  }
  const { buildAuthConfig } = await import("./core/ai");
  const { resolveCliReasoning } = await import("./core/cli/reasoning");
  const { sessions } = await import("./core/session");
  const { config: appConfig } = await import("./core/config");

  assertSupportedPentestOptions(args);
  const target = getArgRequired("--target");
  const cwd = getArg("--cwd");
  const mode = getArg("--mode");
  const promptRaw = getArg("--prompt") ?? getArg("-p");
  const threatModelRaw = getArg("--threat-model");
  const enableThinking = hasFlag("--extended-thinking");
  const taskDriven = hasFlag("--task-driven");
  const externalFindings = hasFlag("--external-findings");
  const evidenceOutput = nativeRolloutEvidenceOutput();

  // Resolve and combine threat model + prompt
  const resolvedTm = threatModelRaw
    ? resolveThreatModelPrompt(threatModelRaw)
    : undefined;
  const resolvedPrompt = promptRaw ? resolveFlagValue(promptRaw) : undefined;
  const prompt = combinePromptParts(resolvedTm, resolvedPrompt);

  const pensarConfig = await appConfig.get();
  const model = await resolveCliModel();
  const reasoning = resolveCliReasoning(args, model, pensarConfig);
  const headers = await resolveCliHeaders();
  const { exfilMode, warning: modeWarning } = resolvePentestMode(mode);
  const mcp = await openMcpConnectorsOrExit();

  if (modeWarning) {
    console.warn(modeWarning);
  }

  const sep = "=".repeat(60);
  console.log(`${sep}
PENTEST ORCHESTRATION
${sep}
Target:  ${target}${cwd ? `\nCwd:     ${cwd} (whitebox)` : ""}${exfilMode ? "\nMode:    exfil" : ""}
Model:   ${model}${reasoning ? `\nReasoning: ${reasoning}` : ""}${taskDriven ? "\nTask-driven: enabled" : ""}${externalFindings ? "\nFindings: external evaluation" : ""}${headers ? `\nHeaders: ${Object.keys(headers).length} configured` : ""}${mcp ? `\nMCP:     ${mcp.summary}` : ""}
`);

  const session = await sessions.create({
    name: cwd ? "Whitebox Pentest" : "Blackbox Pentest",
    targets: [target],
    config: {
      ...(reasoning !== undefined
        ? { modelReasoning: { model, setting: reasoning } }
        : {}),
      ...(cwd ? { codebasePath: cwd } : {}),
      ...(exfilMode ? { exfilMode: true } : {}),
      ...(prompt ? { prompt } : {}),
      ...(taskDriven ? { taskDriven: true } : {}),
      ...(evidenceOutput
        ? { nativeRolloutEvidence: { outputDirectory: evidenceOutput } }
        : {}),
      ...(headers !== undefined ? { headers } : {}),
    },
  });
  console.log(`PENSAR_SESSION_PATH:${session.rootPath}`);

  const { runPentestAgent } = await import("./core/api/blackboxPentest");

  const { runWithCliNativeRolloutEvidence } = await import(
    "./cli/native-rollout-evidence"
  );
  const evidence = await runWithCliNativeRolloutEvidence({
    session,
    outputDirectory: evidenceOutput,
    run: async () => {
      const { bus: pentestBus, cleanup: wandbCleanup } =
        await createInstrumentedBus(session, model);
      try {
        const {
          findings,
          findingsPath,
          pocsPath,
          reportPath,
          reportedFindings,
          objectiveResults,
        } = await runPentestAgent({
          target,
          ...(cwd ? { cwd } : {}),
          session,
          model,
          reasoning,
          enableThinking,
          ...(externalFindings ? { findingPolicy: "external" as const } : {}),
          surfaceIntegrationEnabled: pensarConfig.surfaceIntegrationEnabled,
          authConfig: buildAuthConfig(pensarConfig),
          eventBus: pentestBus,
          ...(mcp ? { hooks: { connectorTools: mcp.provider } } : {}),
        });

        if (externalFindings) {
          console.log(`
${sep}
RESULTS
${sep}
Findings:  ${reportedFindings?.length ?? 0}
Evaluation: external`);
          console.log(
            JSON.stringify(
              {
                reportedFindings: reportedFindings ?? [],
                ...(objectiveResults ? { objectiveResults } : {}),
              },
              null,
              2,
            ),
          );
        } else {
          console.log(`
${sep}
RESULTS
${sep}
Findings:  ${findings.length}
Path:      ${findingsPath}
POCs:      ${pocsPath}${reportPath ? `\nReport:    ${reportPath}` : ""}`);
        }
      } finally {
        await mcp?.provider.close();
        await wandbCleanup();
      }
    },
  });
  if (evidence.manifestPath) {
    console.log(`Native evidence: ${evidence.manifestPath}`);
  }
}

async function runTargetedPentest() {
  const { buildAuthConfig } = await import("./core/ai");
  const { resolveCliReasoning } = await import("./core/cli/reasoning");
  const { runTargetedPentestAgent } = await import(
    "./core/api/targetedPentest"
  );
  const { sessions } = await import("./core/session");
  const { config: appConfig } = await import("./core/config");

  const target = getArgRequired("--target");
  const objectives = getAllArgs("--objective");
  const evidenceOutput = nativeRolloutEvidenceOutput();

  const pensarConfig = await appConfig.get();
  const model = await resolveCliModel();
  const reasoning = resolveCliReasoning(args, model, pensarConfig);

  if (objectives.length === 0) {
    console.error("Error: at least one --objective is required");
    process.exit(1);
  }
  const mcp = await openMcpConnectorsOrExit();

  const sep = "=".repeat(60);
  const objectivesList = objectives
    .map((o, i) => `  ${i + 1}. ${o}`)
    .join("\n");
  console.log(`${sep}
TARGETED PENTEST
${sep}
Target:  ${target}
Model:   ${model}${mcp ? `\nMCP:     ${mcp.summary}` : ""}
Objectives:
${objectivesList}
`);

  const headers = await resolveCliHeaders();
  const session = await sessions.create({
    name: "Targeted Pentest",
    targets: [target],
    ...(headers !== undefined || evidenceOutput || reasoning !== undefined
      ? {
          config: {
            ...(reasoning !== undefined
              ? { modelReasoning: { model, setting: reasoning } }
              : {}),
            ...(headers !== undefined ? { headers } : {}),
            ...(evidenceOutput
              ? { nativeRolloutEvidence: { outputDirectory: evidenceOutput } }
              : {}),
          },
        }
      : {}),
  });
  console.log(`PENSAR_SESSION_PATH:${session.rootPath}`);

  const { runWithCliNativeRolloutEvidence } = await import(
    "./cli/native-rollout-evidence"
  );
  const evidence = await runWithCliNativeRolloutEvidence({
    session,
    outputDirectory: evidenceOutput,
    run: async () => {
      const { bus: targetedBus, cleanup: wandbCleanup } =
        await createInstrumentedBus(session, model);
      try {
        const { findings, findingsPath, pocsPath } =
          await runTargetedPentestAgent({
            target,
            objectives,
            session,
            model,
            reasoning,
            authConfig: buildAuthConfig(pensarConfig),
            eventBus: targetedBus,
            ...(mcp ? { connectorTools: mcp.provider } : {}),
          });

        console.log(`
${sep}
RESULTS
${sep}
Findings:  ${findings.length}
Path:      ${findingsPath}
POCs:      ${pocsPath}`);
      } finally {
        await mcp?.provider.close();
        await wandbCleanup();
      }
    },
  });
  if (evidence.manifestPath) {
    console.log(`Native evidence: ${evidence.manifestPath}`);
  }
}

async function runThreatModel() {
  const { buildAuthConfig } = await import("./core/ai");
  const { resolveCliReasoning } = await import("./core/cli/reasoning");
  const { AgentEventBus } = await import("./core/eventBus");
  const { runThreatModelWorkflow } = await import("./core/api/threatModel");
  const { config: appConfig } = await import("./core/config");
  const path = await import("node:path");

  const pensarConfig = await appConfig.get();
  const model = await resolveCliModel();
  const reasoning = resolveCliReasoning(args, model, pensarConfig);

  const outputArg = getArg("--output") ?? getArg("-o") ?? "threat-model.md";
  const resolvedPath = path.isAbsolute(outputArg)
    ? outputArg
    : path.resolve(process.cwd(), outputArg);

  const sep = "=".repeat(60);
  console.log(`${sep}
THREAT MODEL GENERATION
${sep}
Codebase: ${process.cwd()}
Output:   ${resolvedPath}
Model:    ${model}
`);

  const threatBus = new AgentEventBus();
  threatBus.on("text-delta", (d) => process.stdout.write(d.text));
  threatBus.on("tool-call-complete", (d) => console.log(`\n  → ${d.toolName}`));
  threatBus.on("tool-result", (d) => console.log(`  ✓ ${d.toolName}`));
  threatBus.on("error", (d) => console.error("Error:", d.error));

  reportHerdrState("working");
  await runThreatModelWorkflow({
    codebasePath: process.cwd(),
    outputPath: resolvedPath,
    model,
    reasoning,
    authConfig: buildAuthConfig(pensarConfig),
    eventBus: threatBus,
  });

  console.log(
    `\n${sep}\nCOMPLETE\n${sep}\nThreat model written to: ${resolvedPath}`,
  );
}

async function runOperator() {
  const { buildAuthConfig } = await import("./core/ai");
  const { resolveCliReasoning } = await import("./core/cli/reasoning");
  const { runOffensiveSecurityAgent } = await import("./core/api/offesecAgent");
  const { sessions, prepareConversationMessages } = await import(
    "./core/session"
  );
  const { CLI_OPERATOR_TOOL_NAMES } = await import("./core/tools");
  const { config: appConfig } = await import("./core/config");
  const { createInterface } = await import("node:readline");
  const { readFileSync, existsSync } = await import("node:fs");
  const path = await import("node:path");
  const { stepCountIs } = await import("ai");
  type ModelMessage = import("ai").ModelMessage;

  const promptRaw = getArg("-p") ?? getArg("--prompt");
  if (!promptRaw) {
    console.error("Error: -p <prompt> is required");
    process.exit(1);
  }

  const prompt = resolveFlagValue(promptRaw);
  const systemRaw = getArg("-s") ?? getArg("--system");
  let systemPrompt = systemRaw ? resolveFlagValue(systemRaw) : undefined;
  const defaultV2Mode = hasFlag("--default-v2");
  if (
    defaultV2Mode &&
    ["--lance", "--fast-strike", "--task-driven"].some((flag) => hasFlag(flag))
  ) {
    throw new Error(
      "Default v2 cannot be combined with Lance, Strike, or task-driven workflows",
    );
  }
  const findingPolicy = hasFlag("--external-findings") ? "external" : "native";
  let skillsRegistry: import("./core/skills").SkillsRegistry | undefined;
  let approvalGate: import("./core/operator").ApprovalGate | undefined;
  if (defaultV2Mode) {
    const { createSkillsRegistry } = await import("./core/skills");
    const { buildDefaultV2SystemPrompt } = await import("./core/harness");
    const { ApprovalGate } = await import("./core/operator");
    skillsRegistry = createSkillsRegistry();
    await skillsRegistry.load({ projectRoot: process.cwd() });
    systemPrompt = [
      systemPrompt ?? buildDefaultV2SystemPrompt({ findingPolicy }),
      skillsRegistry.buildCatalog("default-v2"),
    ]
      .filter(Boolean)
      .join("\n\n");
    approvalGate = new ApprovalGate({ requireApproval: false });
  }
  const target = getArg("--target");
  const evidenceOutput = nativeRolloutEvidenceOutput();
  const pensarConfig = await appConfig.get();
  const model = await resolveCliModel();
  const reasoning = resolveCliReasoning(args, model, pensarConfig);
  const mcp = await openMcpConnectorsOrExit();

  const sep = "─".repeat(60);
  console.log(`${sep}
OPERATOR SESSION
${sep}
Model:   ${model}${defaultV2Mode ? "\nHarness: default-v2" : ""}${target ? `\nTarget:  ${target}` : ""}${mcp ? `\nMCP:     ${mcp.summary}` : ""}
${sep}\n`);

  const headers = await resolveCliHeaders();
  const session = await sessions.create({
    name: "Operator Session",
    targets: target ? [target] : [],
    config: {
      ...(reasoning !== undefined
        ? { modelReasoning: { model, setting: reasoning } }
        : {}),
      mode: "operator",
      agentCwd: process.cwd(),
      operatorSettings: {
        initialMode: "auto",
        requireApproval: false,
        enableSuggestions: false,
        defaultV2Mode,
        findingPolicy,
      },
      ...(headers !== undefined ? { headers } : {}),
      ...(evidenceOutput
        ? { nativeRolloutEvidence: { outputDirectory: evidenceOutput } }
        : {}),
    },
  });

  const { runWithCliNativeRolloutEvidence } = await import(
    "./cli/native-rollout-evidence"
  );
  const evidence = await runWithCliNativeRolloutEvidence({
    session,
    outputDirectory: evidenceOutput,
    run: async () => {
      const { bus, cleanup: wandbCleanup } = await createInstrumentedBus(
        session,
        model,
      );

      let currentPrompt = prompt;
      let messages: ModelMessage[] | undefined;

      const rl = createInterface({
        input: process.stdin,
        output: process.stdout,
      });

      // Closing stdin never calls a pending question's callback; treat it as exit.
      let inputClosed = false;
      rl.once("close", () => {
        inputClosed = true;
      });

      const askFollowUp = (): Promise<string | null> =>
        new Promise((resolve) => {
          reportHerdrState("idle");
          process.stdout.write(`\n${sep}\n`);
          if (inputClosed) return resolve(null);
          const onClose = () => resolve(null);
          rl.once("close", onClose);
          rl.question("follow-up (empty to exit): ", (answer) => {
            rl.off("close", onClose);
            const trimmed = answer.trim();
            resolve(trimmed || null);
          });
        });

      try {
        for (;;) {
          reportHerdrState("working");
          await runOffensiveSecurityAgent({
            prompt: currentPrompt,
            mode: defaultV2Mode ? "default-v2" : "default",
            findingPolicy,
            skillsRegistry,
            approvalGate,
            ...(systemPrompt ? { system: systemPrompt } : {}),
            model,
            reasoning,
            target,
            activeTools: [...CLI_OPERATOR_TOOL_NAMES],
            stopWhen: stepCountIs(10000),
            authConfig: buildAuthConfig(pensarConfig),
            eventBus: bus,
            session,
            ...(defaultV2Mode
              ? {
                  newMessages: [
                    { role: "user" as const, content: currentPrompt },
                  ],
                }
              : { messages }),
            ...(mcp ? { connectorTools: mcp.provider } : {}),
          });

          // Read back persisted messages for the next turn
          const messagesPath = path.join(session.rootPath, "messages.json");
          if (!defaultV2Mode && existsSync(messagesPath)) {
            const raw = JSON.parse(readFileSync(messagesPath, "utf-8"));
            const allMessages: ModelMessage[] = Array.isArray(raw) ? raw : [];
            messages = prepareConversationMessages(allMessages, {
              preserveHistory: defaultV2Mode,
              resume: true,
            });
          }

          if (defaultV2Mode && !process.stdin.isTTY) break;
          const followUp = await askFollowUp();
          if (!followUp) break;
          currentPrompt = followUp;
          // Append the follow-up as a user message so the conversation
          // ends with a user turn (required by Anthropic models).
          if (!defaultV2Mode)
            messages = prepareConversationMessages(
              [...(messages ?? []), { role: "user", content: followUp }],
              { preserveHistory: defaultV2Mode },
            );
        }
      } finally {
        rl.close();
        await mcp?.provider.close();
        await wandbCleanup();
      }

      console.log(`\nSession: ${session.rootPath}`);
    },
  });
  if (evidence.manifestPath) {
    console.log(`Native evidence: ${evidence.manifestPath}`);
  }
}

async function runUpgrade() {
  const currentVersion = getCurrentVersion();
  console.log(`Current version: v${currentVersion}\nChecking for updates...`);

  const result = await upgrade({ interactive: true });
  console.log(`\n${result.message}`);

  // Set the code and unwind — the top-level finally flushes traces before
  // the process exits; a direct exit would discard them.
  process.exitCode = result.success ? 0 : 1;
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

const tuiArgs = withoutMcpFlags(args);
const tuiRequested = tuiArgs.length === 0 || tuiArgs[0] === "--resume";
const operatorRequested =
  !(command === "pentest" && hasFlag("--default-v2")) &&
  (hasFlag("-p") ||
    command === "--prompt" ||
    (command === "--default-v2" && hasFlag("--prompt")));
const showVersion =
  command === "version" || command === "--version" || command === "-v";
const showUsage =
  command === "help" || command === "--help" || command === "-h";
const informationalCommand =
  !tuiRequested && !operatorRequested && (showVersion || showUsage);
const headlessHerdr =
  !tuiRequested &&
  process.stdin.isTTY &&
  process.stdout.isTTY &&
  (operatorRequested ||
    command === "pentest" ||
    command === "targeted-pentest" ||
    command === "threat-model")
    ? createHerdrReporter()
    : null;
let headlessHerdrSession: HerdrReport["session"];
// Closed on a signal too, which exits without reaching the run's finally.
let cliMcpProvider: { close(): Promise<void> } | undefined;

// Standalone CLI entrypoint: own the optional OTel runtime. No-op unless an
// OTLP endpoint is configured; the TUI branch below takes over the process
// and manages the runtime's lifecycle in its own exit path.
const observability =
  command === "export-trajectory" ||
  (informationalCommand &&
    (isOtelSdkDisabled(process.env) || !resolveTracesEndpoint(process.env)))
    ? null
    : await import("./core/observability/runtime");
const observabilityRuntime = observability?.startObservabilityRuntime() ?? null;
const standaloneRuntime = observabilityRuntime && {
  ...observabilityRuntime,
  shutdown: async () => {
    const [result] = await Promise.all([
      observabilityRuntime.shutdown().catch(() => "completed" as const),
      headlessHerdr?.release(),
      cliMcpProvider?.close(),
    ]);
    return result;
  },
};
// Signals and fatal errors flush traces (bounded) before exiting — headless
// commands only; the TUI installs its own handlers alongside renderer
// teardown.
const exitAfterObservabilityShutdown =
  observability !== null && standaloneRuntime !== null && !tuiRequested
    ? observability.installObservabilityExitHandlers(standaloneRuntime, {
        onError: (error) => {
          console.error("Uncaught exception:", error);
        },
      })
    : null;

// Tell Console which command is talking to it; one place, so a command added
// below is covered without another edit.
setCurrentCommand(command);

try {
  if (tuiRequested) {
    const options = parseTuiArgs(args);
    if (process.env.PENSAR_NO_TUI === "1") {
      console.error(
        "TUI mode requires Bun. Install Bun (https://bun.sh) or use a standalone binary release for interactive mode.",
      );
      console.error("All other commands work with Node — run 'pensar --help'.");
      await standaloneRuntime?.shutdown();
      process.exitCode = 1;
    } else {
      const { startTui } = await import("./tui/index.tsx");
      await startTui(options);
    }
  } else if (operatorRequested) {
    await runOperator();
  } else if (showVersion) {
    console.log(`v${version}`);
  } else if (showUsage) {
    showHelp();
  } else if (command === "export-trajectory") {
    process.argv = [process.argv[0], process.argv[1], ...args.slice(1)];
    await import("./cli/export-trajectory");
  } else if (command === "upgrade" || command === "update") {
    await runUpgrade();
  } else if (command === "pentest") {
    await runPentest();
  } else if (command === "targeted-pentest") {
    await runTargetedPentest();
  } else if (command === "login" || command === "auth") {
    process.argv = [process.argv[0], process.argv[1], ...args.slice(1)];
    await import("./cli/auth");
  } else if (command === "uninstall") {
    process.argv = [process.argv[0], process.argv[1], ...args.slice(1)];
    await import("./cli/uninstall");
  } else if (command === "apps") {
    process.argv = [process.argv[0], process.argv[1], ...args.slice(1)];
    await import("./cli/apps");
  } else if (command === "topology") {
    process.argv = [process.argv[0], process.argv[1], ...args.slice(1)];
    await import("./cli/topology");
  } else if (command === "pentests") {
    process.argv = [process.argv[0], process.argv[1], ...args.slice(1)];
    await import("./cli/pentests");
  } else if (command === "agent-runs") {
    const { runAgentRunsCommand } = await import("./cli/agent-runs");
    await runAgentRunsCommand(args.slice(1));
  } else if (command === "targets") {
    process.argv = [process.argv[0], process.argv[1], ...args.slice(1)];
    await import("./cli/targets");
  } else if (command === "incidents") {
    process.argv = [process.argv[0], process.argv[1], ...args.slice(1)];
    await import("./cli/incidents");
  } else if (command === "issues") {
    process.argv = [process.argv[0], process.argv[1], ...args.slice(1)];
    await import("./cli/issues");
  } else if (command === "knowledge") {
    process.argv = [process.argv[0], process.argv[1], ...args.slice(1)];
    await import("./cli/knowledge");
  } else if (command === "fixes") {
    process.argv = [process.argv[0], process.argv[1], ...args.slice(1)];
    await import("./cli/fixes");
  } else if (command === "remediations") {
    process.argv = [process.argv[0], process.argv[1], ...args.slice(1)];
    await import("./cli/remediations");
  } else if (command === "logs") {
    process.argv = [process.argv[0], process.argv[1], ...args.slice(1)];
    await import("./cli/logs");
  } else if (command === "config") {
    process.argv = [process.argv[0], process.argv[1], ...args.slice(1)];
    await import("./cli/config");
  } else if (command === "threat-model") {
    await runThreatModel();
  } else if (command === "doctor") {
    const { runDoctor } = await import("./core/doctor");
    await runDoctor();
  } else {
    console.error(`Error: Unknown command '${command}'`);
    console.error();
    console.error("Run 'pensar --help' for usage information");
    // Unwind with the error code — the top-level finally flushes before exit.
    process.exitCode = 1;
  }
} catch (error) {
  if (
    exitAfterObservabilityShutdown !== null &&
    observabilityRuntime !== null
  ) {
    await exitAfterObservabilityShutdown(1, error, "uncaughtException");
  } else {
    await standaloneRuntime?.shutdown();
  }
  throw error;
} finally {
  // The TUI owns its runtime lifecycle after import.
  if (exitAfterObservabilityShutdown !== null && standaloneRuntime !== null) {
    const shutdownResult = await standaloneRuntime.shutdown();
    // A timed-out exporter can still own live HTTP handles, and pentest tool
    // subsystems can leave handles open after completion.
    if (
      shutdownResult === "timed-out" ||
      command === "pentest" ||
      command === "targeted-pentest"
    ) {
      await exitAfterObservabilityShutdown(
        typeof process.exitCode === "number" ? process.exitCode : 0,
      );
    }
  }
}
