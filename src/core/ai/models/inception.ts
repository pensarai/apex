import type { ModelInfo } from "../ai";

export const INCEPTION_MODELS: ModelInfo[] = [
  {
    id: "mercury-2",
    name: "Mercury 2",
    provider: "inception",
    contextLength: 128_000,
    inputModalities: ["text"],
  },
];
