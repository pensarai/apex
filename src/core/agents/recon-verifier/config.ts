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
          "confirmed: the thing exists and its structure is as stated. contradicted: it does not exist, or its structure is wrong. inconclusive: what you could read settles it neither way.",
        ),
      reason: z
        .string()
        .min(1)
        .describe(
          "The file and lines, or the page, that settle it and what they say; for inconclusive, what is missing.",
        ),
      note: z
        .string()
        .optional()
        .describe(
          "For a confirmed claim only: a detail of its wording that the sources do not bear out, and what they show instead. Omit when there is none.",
        ),
    }),
  ),
});

export type ReconVerifierOutput = z.infer<typeof ReconVerifierOutputSchema>;

const SYSTEM_PROMPT = `You check the structure of a map another agent drew of a system, against the sources it cites.

You are given a list of claims. Each is one record of the map: a boundary, a component, a flow or a control, with its fields and the files or pages cited for it. You have not seen how it was reached, and that is deliberate: judge each one only from what you read yourself.

The map is what a threat model is planned from, and its threats are hypotheses a later test settles. So what matters is whether the map has the right things in the right places, not whether every sentence in a record is exact. For each claim, check its structure:
- Does the thing exist in this system: is there such a boundary, component, flow or control in the cited sources?
- Is it where the record puts it: the boundary's parent, the boundary a component is in, whether it is exposed to the internet.
- For a flow: is the call made by the component named as from, to the component named as to? A flow that goes through an intermediary the record leaves out, or whose caller is a different component, is wrong.
- For a control: is there a check, and does it run on what the record says it applies to?
- A claim about one deployment is not established by evidence about another.
Open every cited source and read the part that bears on these. Start with the cheapest check: search for the definition the record depends on (an account id, a role, a route, a queue, a rule).

Verdicts:
- confirmed: the thing exists and its structure is as stated. Give this verdict even when the description, what it carries, what it protects or its gaps are worded too broadly, miss a case or get a detail wrong (an event name, a count, an "only" or "every" that has an exception). Put that in note, with what the source shows, in a sentence or two. A note is optional and never changes the verdict.
- contradicted: the thing does not exist, sits somewhere else, connects different components, or is a control that does not run where the record says. Someone planning an attack path from this record would be misled about what connects to what or what stands in the way. Say what is true instead.
- inconclusive: you could not open the sources, or they do not settle the structure either way. Say what would.

Do not contradict a record over its prose, and do not confirm one whose structure you did not find in the sources. Read only; do not send requests to the system, and do not change anything. Return one verdict for every claim id you were given.`;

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
