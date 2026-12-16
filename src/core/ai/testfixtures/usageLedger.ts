import type { UsageCallbackContext, UsageRecorder } from "../ai";
import type { InferenceAttempt } from "../inference-attempt";

/** Custom-provider config that gives `custom:fx:m` a small context window. */
export const constrainedWindowProviders = (contextLength: number) => ({
  fx: {
    baseUrl: "https://example.invalid/v1",
    models: [{ id: "m", contextLength, maxOutputTokens: 2_000 }],
  },
});

interface LedgerEntry {
  model: string;
  inputTokens: number;
  outputTokens: number;
  context?: UsageCallbackContext;
}

/**
 * A parent usage ledger keyed like Console's durable recorder (session, stepSeq):
 * a replayed report with the same key is delivered but never charged twice.
 */
export function createUsageLedger() {
  const charged = new Map<string, LedgerEntry>();
  let delivered = 0;
  const recorder: UsageRecorder = (
    model,
    inputTokens,
    outputTokens,
    context,
  ) => {
    delivered += 1;
    const key = `${context?.sessionId}:${context?.stepSeq}`;
    if (!charged.has(key))
      charged.set(key, { model, inputTokens, outputTokens, context });
  };
  const entries = () => [...charged.values()];
  return {
    recorder,
    entries,
    delivered: () => delivered,
    totals: () =>
      entries().reduce(
        (sum, entry) => ({
          input: sum.input + entry.inputTokens,
          output: sum.output + entry.outputTokens,
        }),
        { input: 0, output: 0 },
      ),
    missing: () => entries().filter((entry) => entry.context?.usageMissing),
  };
}

/** Sums settled attempts' provider usage; attempts the provider never reported usage for are listed apart. */
export function attemptTotals(attempts: InferenceAttempt[]) {
  const reported = attempts.filter(
    (attempt) =>
      attempt.tokens.inclusiveInput !== null || attempt.tokens.output !== null,
  );
  return {
    input: reported.reduce((n, a) => n + (a.tokens.inclusiveInput ?? 0), 0),
    output: reported.reduce((n, a) => n + (a.tokens.output ?? 0), 0),
    unreported: attempts.filter((attempt) => !reported.includes(attempt)),
  };
}
