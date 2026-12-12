import type { Config } from "../config/config";
import { getSavedModelForConfig } from "../providers/utils";
import {
  hasMcpFlags,
  type McpFlags,
  parseMcpFlags,
  withoutMcpFlags,
} from "./mcpFlags";
import { resolveExplicitCliModel } from "./model";

export interface TuiOptions {
  sessionId?: string;
  modelId?: string;
  restoredModelId?: string;
  /** Set only when an MCP flag was given. */
  mcp?: McpFlags;
}

export function parseTuiArgs(argv: readonly string[]): TuiOptions {
  if (!hasMcpFlags(argv)) return parseSessionArgs(argv);
  const mcp = parseMcpFlags(argv);
  return { ...parseSessionArgs(withoutMcpFlags(argv)), mcp };
}

function parseSessionArgs(args: readonly string[]): TuiOptions {
  if (args.length === 0) return {};
  if (args[0] !== "--resume") {
    throw new Error("Use pensar --resume <session-id> [--model <model>].");
  }

  const sessionId = args[1];
  if (!sessionId || !/^[a-zA-Z0-9][a-zA-Z0-9_-]*$/.test(sessionId)) {
    throw new Error("--resume requires a saved session ID.");
  }
  if (args.length === 2) return { sessionId };

  const modelId = args[3];
  if (
    args.length !== 4 ||
    !["--model", "--model-id"].includes(args[2] ?? "") ||
    !modelId?.trim() ||
    modelId.startsWith("-")
  ) {
    throw new Error("Use pensar --resume <session-id> [--model <model>].");
  }
  return args[2] === "--model-id"
    ? { sessionId, restoredModelId: modelId }
    : { sessionId, modelId };
}

export function resolveTuiModelConfig(
  options: TuiOptions,
  config: Config,
): Config {
  if (options.modelId && options.restoredModelId)
    throw new Error("Use one model override.");
  const modelId =
    options.restoredModelId ??
    resolveExplicitCliModel({
      model: options.modelId,
      localModelName: config.localModelName,
      customProviders: config.customProviders,
      validateAvailability: false,
    });
  if (!modelId) return config;
  const selected: Config = {
    ...config,
    selectedModelId: modelId,
    modelSelectionVersion: 1,
  };
  if (!getSavedModelForConfig(selected))
    throw new Error(`The saved model is unavailable: ${modelId}`);
  return selected;
}
