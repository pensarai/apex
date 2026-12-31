import type { ModelInfo } from "../ai";

// Limits from https://api.inference.net/v1/models.
export const INFERENCE_MAX_OUTPUT_TOKENS: Readonly<Record<string, number>> = {
  "inference:deepseek-v4.1-flash-1017-cyber": 393_216,
  "inference:deepseek-v4.1-flash-1214-cyber": 943_718,
  "inference:kimi-k3.1-pro-cyber": 1_048_576,
};

export const INFERENCE_MODELS: ModelInfo[] = [
  {
    id: "inference:deepseek-v4.1-flash-1017-cyber",
    name: "DeepSeek V4.1 Flash 1017 Cyber",
    provider: "inference",
    contextLength: 1_040_000,
    inputModalities: ["text", "image"],
    toolResultModalities: ["text"],
  },
  {
    id: "inference:deepseek-v4.1-flash-1214-cyber",
    name: "DeepSeek V4.1 Flash 1214 Cyber",
    provider: "inference",
    contextLength: 1_040_000,
    inputModalities: ["text", "image"],
    toolResultModalities: ["text"],
  },
  {
    id: "inference:kimi-k3.1-pro-cyber",
    name: "Kimi K3.1 Pro Cyber",
    provider: "inference",
    contextLength: 1_048_576,
    inputModalities: ["text", "image"],
    toolResultModalities: ["text"],
  },
];
