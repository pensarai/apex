import { createHash, randomUUID } from "node:crypto";
import { reduceCheck as reduceCheckEvents } from "./reduce";
import {
  type ActorHandoffFailureKind,
  type Check,
  type CheckEvent,
  CheckEventSchema,
  type Observation,
  OpaqueActorRefSchema,
  readCheck,
} from "./schema";

export type { ActorHandoffFailureKind } from "./schema";

export type BrowserStateMode = "isolated" | "cloned" | "shared";
export type BrowserHostCapability = Readonly<{
  hostId: string;
  stateMode: BrowserStateMode;
}>;

export const BROWSER_HOST_CAPABILITIES = [
  { hostId: "apex-local-mcp-separate", stateMode: "isolated" },
  { hostId: "apex-local-mcp-inherited", stateMode: "shared" },
  { hostId: "apex-sandbox-playwright", stateMode: "shared" },
  { hostId: "console-toolboxd-forked", stateMode: "cloned" },
  { hostId: "console-toolboxd-shared", stateMode: "shared" },
  { hostId: "console-toolboxd-unseeded", stateMode: "isolated" },
] as const satisfies readonly BrowserHostCapability[];

export type BrowserHostId =
  (typeof BROWSER_HOST_CAPABILITIES)[number]["hostId"];

export function getBrowserHostCapability(
  hostId: string,
): BrowserHostCapability {
  const capability = BROWSER_HOST_CAPABILITIES.find(
    (candidate) => candidate.hostId === hostId,
  );
  if (!capability) throw new Error("Unsupported browser host");
  return { ...capability };
}

export function createOpaqueActorRef(
  accountId: string,
  namespace = "",
): string {
  const digest = createHash("sha256")
    .update(JSON.stringify([namespace, accountId]))
    .digest("hex");
  return `actor_${digest.slice(0, 16)}`;
}

const secretKey =
  /^(?:(?:proxy)?authorization|(?:set)?cookies?|(?:session|access|refresh|bearer|auth|id)?tokens?|(?:client|api)?secrets?|(?:api|private)keys?|(?:browser)?storage(?:state)?|localstorage|sessionstorage|credentials?|passwords?|passwd|bearer)$/i;
const secretValue =
  /\b(?:bearer|basic)\s+[\w.+/=-]+|\beyJ[\w-]+\.[\w-]+\.[\w-]+\b|(?:https?:\/\/)[^/\s]+:[^/\s]+@|\b(?:authorization|cookies?|storage[_ -]?state|local[_ -]?storage|session[_ -]?storage|passwords?|credentials?|secrets?|tokens?|(?:access|refresh|api)[_ -]?(?:token|key))["']?\s*[:=]\s*[^\s,;]+/i;

export function assertResultFreeOfSecrets(result: unknown): void {
  const seen = new WeakSet<object>();
  function visit(value: unknown): void {
    if (typeof value === "string" && secretValue.test(value)) {
      throw new Error("Shared check data contains a secret");
    }
    if (value === null || typeof value !== "object" || seen.has(value)) return;
    seen.add(value);
    for (const [key, item] of Object.entries(value)) {
      if (secretKey.test(key.replace(/[^\p{L}\d]/gu, ""))) {
        throw new Error("Shared check data contains a secret");
      }
      visit(item);
    }
  }
  visit(result);
}

export type IdentityProbeResult =
  | { status: "authenticated"; actorRef: string; sessionEpoch?: string }
  | { status: "expired"; reason: string }
  | { status: "missing_clone"; reason: string }
  | { status: "reconnected"; actorRef?: string; reason: string }
  | { status: "unavailable"; reason: string };

export type TrustedIdentityProbe = () => Promise<IdentityProbeResult>;

type IdentityVerification =
  | { sessionEpoch: string | undefined }
  | { failureKind: ActorHandoffFailureKind };

async function verifyIdentity(
  probe: TrustedIdentityProbe,
  expectedActorRef: string,
): Promise<IdentityVerification> {
  try {
    const identity = await probe();
    switch (identity.status) {
      case "authenticated":
        return identity.actorRef === expectedActorRef
          ? { sessionEpoch: identity.sessionEpoch }
          : { failureKind: "identity_mismatch" };
      case "expired":
        return { failureKind: "expired_session" };
      case "missing_clone":
      case "reconnected":
        return { failureKind: identity.status };
      case "unavailable":
        break;
    }
  } catch {
    return { failureKind: "probe_unavailable" };
  }
  return { failureKind: "probe_unavailable" };
}

export interface ActorCheckProposal {
  observations: readonly Pick<Observation, "verdict">[];
  decision:
    | { verdict: Observation["verdict"]; evidenceIndexes: readonly number[] }
    | { verdict: "blocked" | "not-tested" };
}

export interface ActorGuardInput {
  checkKey: Check;
  expectedActorRef: string;
  probe?: TrustedIdentityProbe;
  execute: () => Promise<ActorCheckProposal>;
  now?: () => number;
}

export type ActorHandoffOutcome = Awaited<
  ReturnType<ActorHandoffCoordinator["runCheckWithActorGuard"]>
>;

export class ActorHandoffBlockedError extends Error {
  constructor(readonly handoff: ActorHandoffOutcome) {
    super(`Actor handoff blocked: ${handoff.failureKind}`);
    this.name = "ActorHandoffBlockedError";
  }
}

export type ActorHandoffBinding<TBrowser> = Pick<
  ActorGuardInput,
  "checkKey" | "expectedActorRef"
> & {
  probe?: (browser: TBrowser) => ReturnType<TrustedIdentityProbe>;
  propose?: (value: unknown) => ActorCheckProposal;
};

export async function guardActorHandoff<TResult>(
  binding: Pick<ActorHandoffBinding<never>, "propose">,
  runCheck: (
    execute: ActorGuardInput["execute"],
  ) => Promise<ActorHandoffOutcome>,
  run: () => Promise<TResult>,
): Promise<TResult> {
  let value: TResult | undefined;
  const outcome = await runCheck(async () => {
    value = await run();
    return (
      binding.propose?.(value) ?? {
        observations: [],
        decision: { verdict: "not-tested" },
      }
    );
  });
  if (outcome.failureKind) throw new ActorHandoffBlockedError(outcome);
  return value as TResult;
}

type SharedActor = {
  actorRef: string;
  count: number;
  drained: Promise<void>;
  drain: () => void;
};

export class ActorHandoffCoordinator {
  private readonly capability: BrowserHostCapability;
  private readonly conflictPolicy: "block" | "serialize";
  private active?: SharedActor;

  constructor({
    hostId,
    sharedConflictPolicy = "block",
  }: {
    hostId: BrowserHostId;
    sharedConflictPolicy?: "block" | "serialize";
  }) {
    this.capability = getBrowserHostCapability(hostId);
    this.conflictPolicy = sharedConflictPolicy;
  }

  private async acquire(actorRef: string): Promise<(() => void) | undefined> {
    while (this.active && this.active.actorRef !== actorRef) {
      if (this.conflictPolicy === "block") return undefined;
      await this.active.drained;
    }
    if (!this.active) {
      const { promise, resolve } = Promise.withResolvers<void>();
      this.active = { actorRef, count: 0, drained: promise, drain: resolve };
    }
    const group = this.active;
    group.count++;
    return () => {
      if (--group.count === 0) {
        this.active = undefined;
        group.drain();
      }
    };
  }

  async runCheckWithActorGuard({
    checkKey,
    expectedActorRef,
    probe,
    execute,
    now = Date.now,
  }: ActorGuardInput) {
    const parsed = readCheck(checkKey);
    if (
      parsed.state !== "known" ||
      !OpaqueActorRefSchema.safeParse(expectedActorRef).success ||
      parsed.check.assignment.actorId !== expectedActorRef
    ) {
      throw new Error("Check must be bound to the expected opaque actor");
    }

    const { checkId } = parsed.check;
    const time = now();
    if (!Number.isFinite(time)) throw new Error("Invalid attempt time");
    const attemptId = `${time}-${randomUUID()}`;
    const attempt = { version: 1, checkId, attemptId } as const;
    const events: CheckEvent[] = [
      {
        ...attempt,
        kind: "attempt",
        state: "started",
        eventId: `${attemptId}:start`,
      },
    ];
    const finish = (failureKind: ActorHandoffFailureKind | null) => {
      events.push({
        ...attempt,
        kind: "attempt",
        state: "finished",
        eventId: `${attemptId}:finish`,
      });
      const result = reduceCheckEvents(parsed.check, events);
      assertResultFreeOfSecrets({ result, events });
      return {
        result,
        events,
        failureKind,
        hostCapability: { ...this.capability },
      };
    };
    const decisionFields = {
      ...attempt,
      kind: "decision",
      eventId: `${attemptId}:decision`,
    } as const;
    const block = (reason: ActorHandoffFailureKind) => {
      events.push({
        ...decisionFields,
        verdict: "blocked",
        reason,
        actorRef: expectedActorRef,
      });
      return finish(reason);
    };

    if (!probe) return block("probe_unavailable");

    let release: (() => void) | undefined;
    if (this.capability.stateMode === "shared") {
      release = await this.acquire(expectedActorRef);
      if (!release) return block("isolation_unavailable");
    }
    try {
      const before = await verifyIdentity(probe, expectedActorRef);
      if ("failureKind" in before) return block(before.failureKind);
      const proposal = await execute();
      const after = await verifyIdentity(probe, expectedActorRef);
      if ("failureKind" in after) return block(after.failureKind);
      if (before.sessionEpoch !== after.sessionEpoch)
        return block("reconnected");

      assertResultFreeOfSecrets(proposal);
      const observations = proposal.observations.map(({ verdict }, i) =>
        CheckEventSchema.parse({
          ...attempt,
          kind: "observation",
          eventId: `${attemptId}:observation:${i}`,
          verdict,
        }),
      );
      const decision = proposal.decision;
      const evidence =
        "evidenceIndexes" in decision
          ? {
              evidenceIds: decision.evidenceIndexes.map(
                (index) =>
                  observations[index]?.eventId ?? `${attemptId}:missing`,
              ),
            }
          : {};
      events.push(
        ...observations,
        CheckEventSchema.parse({
          ...decisionFields,
          verdict: decision.verdict,
          ...evidence,
        }),
      );
      return finish(null);
    } finally {
      release?.();
    }
  }
}
