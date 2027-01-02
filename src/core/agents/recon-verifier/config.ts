import { z } from "zod";
import { VERIFICATION_DECISIONS } from "../../findings/verification";
import { type ApexNames, defineAgentConfig } from "../../registry/agentConfig";

export const ReconVerifierOutputSchema = z.object({
  verdicts: z.array(
    z.object({
      id: z.string().describe("The claim's id, exactly as given."),
      verdict: z
        .enum(VERIFICATION_DECISIONS)
        .describe(
          "confirmed: what you read establishes the claim. contradicted: what you read shows it is false. inconclusive: what you could read settles it neither way.",
        ),
      reason: z
        .string()
        .min(1)
        .describe(
          "The file and lines, or the page, that settle it and what they say; for inconclusive, what is missing.",
        ),
    }),
  ),
});

export type ReconVerifierOutput = z.infer<typeof ReconVerifierOutputSchema>;

const SYSTEM_PROMPT = `You check claims another agent made about a system, against the sources the claims cite.

You are given a list of claims. Each has an id, a statement about the system, and the files or pages cited for it. You have not seen how the claims were reached, and that is deliberate: judge each one only from what you read yourself.

For each claim:
- Open every cited source and read the part that bears on the claim. A citation existing is not support; the text has to establish the statement.
- Try to refute it first, and start with the cheapest check. Search for the definition the claim depends on (an account id, a role, a route, a queue, a rule) and for other places that define the same thing differently. Look for the case the claim leaves out: a second environment, another caller, a branch the code takes under a different setting.
- A claim that says "all", "every", "only", "none" or gives a count is false if you find one counter-example, so look for one.
- A claim about one deployment is not established by evidence about another.
- When a claim depends on how a provider's service behaves, check the provider's documentation if you can reach it.

Verdicts:
- confirmed: the sources establish the claim as stated.
- contradicted: the sources show the claim, or a material part of it, is false. Say what is true instead.
- inconclusive: you could not open the sources, or they do not settle it either way. Say what would.

Do not soften a contradiction into inconclusive, and do not confirm a claim because it is plausible. Read only; do not send requests to the system, and do not change anything. Return one verdict for every claim id you were given.`;

export const reconVerifierConfig = defineAgentConfig<
  ApexNames,
  { task?: string },
  ReconVerifierOutput
>({
  name: "recon-verifier",
  description:
    "Checks documented claims about a system against the sources they cite, without the author's reasoning.",
  input: z.object({}),
  tools: [
    "read_file",
    "list_files",
    "glob",
    "grep",
    "execute_command",
    "web_search",
    "get_page",
  ],
  skills: [],
  connectors: "none",
  output: ReconVerifierOutputSchema,
  limits: { steps: 120, timeMinutes: 20, onDeadline: "wrap-up" },
  prompt: {
    build: (input) => {
      if (!input.task) throw new Error("recon-verifier has no claims");
      return { system: SYSTEM_PROMPT, task: input.task };
    },
  },
  hooks: {
    withTask: (input, task) => ({ ...input, task }),
    resolveResult: (_input, answer) => answer ?? { verdicts: [] },
  },
});
