import { writeFile } from "node:fs/promises";
import { z } from "zod";
import { OPENROUTER_MODELS } from "../src/core/ai/models/openrouter";
import { OPENROUTER_COMPATIBILITY_MODELS } from "../src/core/ai/models/openrouter-compatibility";
import previousReasoning from "../src/core/ai/models/openrouter-reasoning.json";

const source = "https://openrouter.ai/api/v1/models";
const effort = z.enum([
  "none",
  "minimal",
  "low",
  "medium",
  "high",
  "xhigh",
  "max",
]);
const reasoning = z.object({
  mandatory: z.boolean().optional(),
  default_enabled: z.boolean().optional(),
  supported_efforts: z.array(effort).nullable().optional(),
  default_effort: effort.optional(),
  supports_max_tokens: z.boolean().optional(),
});
export function buildOpenRouterReasoning(
  input: unknown,
  routes: readonly { id: string }[],
  previous: Readonly<Record<string, unknown>>,
) {
  const payload = z
    .object({
      data: z.array(
        z.object({ id: z.string(), reasoning: z.unknown().optional() }),
      ),
    })
    .parse(input);
  const catalog = new Map(payload.data.map((model) => [model.id, model]));
  return Object.fromEntries(
    routes.map(({ id }) => {
      const entry = catalog.get(id);
      const metadata = entry ? entry.reasoning : previous[id];
      return [id, metadata == null ? null : reasoning.parse(metadata)];
    }),
  );
}

async function main() {
  const response = await fetch(source, { signal: AbortSignal.timeout(30_000) });
  if (!response.ok)
    throw new Error(`Model catalog returned HTTP ${response.status}`);
  const models = buildOpenRouterReasoning(
    await response.json(),
    [...OPENROUTER_MODELS, ...OPENROUTER_COMPATIBILITY_MODELS],
    previousReasoning.models,
  );
  await writeFile(
    new URL("../src/core/ai/models/openrouter-reasoning.json", import.meta.url),
    `${JSON.stringify({ source, reviewedAt: new Date().toISOString().slice(0, 10), models }, null, 2)}\n`,
  );
  console.log(
    `Updated reasoning capabilities for ${Object.keys(models).length} OpenRouter routes. Review the diff and run the reasoning tests.`,
  );
}

if (import.meta.main) await main();
