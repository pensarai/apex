import type {
  ActorGuardInput,
  ActorHandoffOutcome,
  CheckAssignment,
  CheckEvent,
} from "../index";

type Reply =
  | "denied"
  | "accessible"
  | "unreachable"
  | "missing-worker"
  | "invalid-identity"
  | "missing-observation"
  | "excluded";

export const coverageCases = [
  { name: "accessible-export", replies: ["denied", "accessible"] },
  { name: "two-denials", replies: ["denied", "denied"] },
  { name: "unreachable-export", replies: ["denied", "unreachable"] },
  { name: "missing-worker", replies: ["denied", "missing-worker"] },
  { name: "invalid-identity", replies: ["denied", "invalid-identity"] },
  { name: "missing-observation", replies: ["denied", "missing-observation"] },
  { name: "excluded-export", replies: ["denied", "excluded"] },
  { name: "no-change", replies: [] },
] as const satisfies readonly { name: string; replies: readonly Reply[] }[];

export async function replayCoverageFixture(
  scenario: (typeof coverageCases)[number],
  checks: {
    createOpaqueActorRef: (accountId: string) => string;
    deriveCheckId: (assignment: CheckAssignment) => string;
  },
  run: (input: ActorGuardInput) => Promise<ActorHandoffOutcome>,
) {
  const { createOpaqueActorRef, deriveCheckId } = checks;
  const actorA = createOpaqueActorRef("synthetic-a");
  const actorB = createOpaqueActorRef("synthetic-b");
  const requested = scenario.replies.map((reply, index) => {
    const assignment = {
      targetId: "synthetic-target",
      resourceId: "synthetic-resource",
      operationId: index === 0 ? "direct" : "export",
      actorId: actorB,
      revision: "v1",
      preconditions: [],
      objectiveId: "read-access",
    };
    return {
      check: {
        version: 1 as const,
        checkId: deriveCheckId(assignment),
        assignment,
      },
      causeId: "synthetic-read-access",
      ...(reply === "excluded" ? { exclusion: "fixture scope policy" } : {}),
    };
  });
  const actions: string[] = [];
  const events: CheckEvent[] = [];
  for (const [index, request] of requested.entries()) {
    const reply = scenario.replies[index];
    if (reply === "missing-worker" || reply === "excluded") continue;
    let executed = false;
    const outcome = await run({
      checkKey: request.check,
      expectedActorRef: actorB,
      probe: async () => ({
        status: "authenticated",
        actorRef: executed && reply === "invalid-identity" ? actorA : actorB,
      }),
      execute: async () => {
        actions.push(request.check.assignment.operationId);
        executed = true;
        if (reply === "unreachable") {
          return { observations: [], decision: { verdict: "blocked" } };
        }
        const verdict = reply === "denied" ? "denied" : "verified";
        return {
          observations: reply === "missing-observation" ? [] : [{ verdict }],
          decision: { verdict, evidenceIndexes: [0] },
        };
      },
    });
    events.push(...outcome.events);
  }
  return {
    input: { requested, events, noChange: scenario.name === "no-change" },
    actions,
  };
}
