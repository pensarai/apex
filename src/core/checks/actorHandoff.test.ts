import { describe, expect, it, vi } from "vitest";
import fixture from "./fixtures/actor-handoff-v1.json";
import {
  type ActorCheckProposal,
  type ActorGuardInput,
  ActorHandoffCoordinator,
  assertResultFreeOfSecrets,
  BROWSER_HOST_CAPABILITIES,
  type BrowserHostId,
  type CheckAssignment,
  CheckEventSchema,
  createOpaqueActorRef,
  deriveCheckId,
  getBrowserHostCapability,
  type IdentityProbeResult,
  reduceCheck,
} from "./index";

const A = createOpaqueActorRef("account-A", "C05");
const B = createOpaqueActorRef("account-B", "C05");

function assignment(actorRef: string): CheckAssignment {
  return {
    targetId: "synthetic-target",
    resourceId: "synthetic-resource",
    operationId: "observe",
    actorId: actorRef,
    revision: "1",
    preconditions: [],
    objectiveId: "C05",
  };
}

function input(
  actorRef: string,
  overrides: Partial<ActorGuardInput> = {},
): ActorGuardInput {
  const checkAssignment = assignment(actorRef);
  return {
    checkKey: {
      version: 1,
      checkId: deriveCheckId(checkAssignment),
      assignment: checkAssignment,
    },
    expectedActorRef: actorRef,
    probe: async () => authenticated(actorRef),
    execute: async () => proposal(),
    now: () => 1,
    ...overrides,
  };
}

function authenticated(
  actorRef: string,
  sessionEpoch = "first",
): IdentityProbeResult {
  return { status: "authenticated", actorRef, sessionEpoch };
}

function proposal(
  verdict: "verified" | "denied" = "verified",
): ActorCheckProposal {
  return {
    observations: [{ verdict }],
    decision: { verdict, evidenceIndexes: [0] },
  };
}

function identity(label: string): IdentityProbeResult {
  switch (label) {
    case "A":
      return authenticated(A);
    case "B":
      return authenticated(B);
    case "expired":
    case "missing_clone":
    case "reconnected":
    case "unavailable":
      return { status: label, reason: "Authorization: Bearer fixture-secret" };
    default:
      throw new Error("Unknown fixture identity");
  }
}

describe("C05 fixture", () => {
  it("matches the complete capability matrix", () => {
    expect(BROWSER_HOST_CAPABILITIES).toEqual(fixture.hosts);
    for (const host of fixture.hosts) {
      expect(getBrowserHostCapability(host.hostId)).toEqual(host);
    }
    expect(() => getBrowserHostCapability("unknown")).toThrow(
      "Unsupported browser host",
    );
  });

  it.each(fixture.cases)("$name", async (example) => {
    const coordinator = new ActorHandoffCoordinator({
      hostId: example.hostId as BrowserHostId,
    });
    const entered = Promise.withResolvers<void>();
    const released = Promise.withResolvers<void>();
    const active = example.activeActor
      ? coordinator.runCheckWithActorGuard(
          input(B, {
            execute: async () => {
              entered.resolve();
              await released.promise;
              return proposal();
            },
          }),
        )
      : undefined;
    if (active) await entered.promise;
    const probe = vi
      .fn(async () => identity(example.after))
      .mockResolvedValueOnce(identity(example.before));
    const execute = vi.fn(async () =>
      proposal(example.proposedVerdict === "denied" ? "denied" : "verified"),
    );
    const request = input(A, { probe, execute });
    try {
      const guarded = await coordinator.runCheckWithActorGuard(request);
      expect(execute).toHaveBeenCalledTimes(example.executed ? 1 : 0);
      expect(probe).toHaveBeenCalledTimes(
        example.activeActor ? 0 : example.executed ? 2 : 1,
      );
      expect(guarded.failureKind).toBe(example.failureKind);
      expect(guarded.result).toMatchObject({
        state: "known",
        complete: !example.failureKind,
        verdict: example.verdict,
        decision: { verdict: example.verdict },
      });
      if (example.failureKind) {
        expect(guarded.result).toMatchObject({
          decision: { reason: example.failureKind, actorRef: A },
          observations: [],
        });
        expect(JSON.stringify(guarded)).not.toContain("fixture-secret");
        expect(JSON.stringify(guarded)).not.toContain(B);
      }
      expect(
        reduceCheck(
          request.checkKey,
          guarded.events.map((event) => CheckEventSchema.parse(event)),
        ),
      ).toEqual(guarded.result);
    } finally {
      released.resolve();
      await active;
    }
  });
});

describe("browser handoffs", () => {
  it.each([
    "apex-local-mcp-separate",
    "console-toolboxd-forked",
  ] as const)("%s preserves the child's identity while the parent switches accounts", async (hostId) => {
    const coordinator = new ActorHandoffCoordinator({ hostId });
    let parentActor = A;
    const childActor = hostId === "console-toolboxd-forked" ? parentActor : A;
    const entered = Promise.withResolvers<void>();
    const switched = Promise.withResolvers<void>();
    const child = coordinator.runCheckWithActorGuard(
      input(A, {
        probe: async () => authenticated(childActor),
        execute: async () => {
          entered.resolve();
          await switched.promise;
          return proposal();
        },
      }),
    );
    await entered.promise;
    parentActor = B;
    const parent = coordinator.runCheckWithActorGuard(
      input(B, {
        probe: async () => authenticated(parentActor),
        execute: async () => {
          switched.resolve();
          return proposal();
        },
      }),
    );
    for (const outcome of await Promise.all([child, parent])) {
      expect(outcome.result).toMatchObject({
        complete: true,
        verdict: "verified",
      });
    }
  });

  it("waits for the active actor's settlement before probing a serialized worker", async () => {
    const coordinator = new ActorHandoffCoordinator({
      hostId: "apex-local-mcp-inherited",
      sharedConflictPolicy: "serialize",
    });
    const finishA = Promise.withResolvers<void>();
    const order: string[] = [];
    let activeActor = A;
    let firstProbes = 0;
    const workerA = coordinator.runCheckWithActorGuard(
      input(A, {
        probe: async () => {
          order.push("probe A");
          const identity = authenticated(activeActor);
          if (++firstProbes === 2) activeActor = B;
          return identity;
        },
        execute: async () => {
          order.push("execute A");
          await finishA.promise;
          return proposal();
        },
      }),
    );
    const workerB = coordinator.runCheckWithActorGuard(
      input(B, {
        probe: async () => {
          order.push("probe B");
          return authenticated(activeActor);
        },
        execute: async () => {
          order.push("execute B");
          return proposal("denied");
        },
      }),
    );
    finishA.resolve();
    const [a, b] = await Promise.all([workerA, workerB]);
    expect(order).toEqual([
      "probe A",
      "execute A",
      "probe A",
      "probe B",
      "execute B",
      "probe B",
    ]);
    expect(a.result).toMatchObject({ complete: true, verdict: "verified" });
    expect(b.result).toMatchObject({ complete: true, verdict: "denied" });
  });

  it("blocks when the epoch changes despite the same authenticated actor", async () => {
    const coordinator = new ActorHandoffCoordinator({
      hostId: "console-toolboxd-forked",
    });
    const probe = vi
      .fn(async () => authenticated(A, "second"))
      .mockResolvedValueOnce(authenticated(A));
    const outcome = await coordinator.runCheckWithActorGuard(
      input(A, { probe }),
    );
    expect(outcome.failureKind).toBe("reconnected");
    expect(outcome.result).toMatchObject({
      complete: false,
      verdict: "blocked",
      observations: [],
    });
  });

  it("fails closed on a throwing probe and releases a shared host on execution errors", async () => {
    const coordinator = new ActorHandoffCoordinator({
      hostId: "apex-sandbox-playwright",
    });
    const thrown = await coordinator.runCheckWithActorGuard(
      input(A, {
        probe: async () => {
          throw new Error("Cookie: fixture-secret");
        },
      }),
    );
    expect(thrown.failureKind).toBe("probe_unavailable");
    expect(JSON.stringify(thrown)).not.toContain("fixture-secret");
    await expect(
      coordinator.runCheckWithActorGuard(
        input(A, {
          execute: async () => {
            throw new Error("execution failed");
          },
        }),
      ),
    ).rejects.toThrow("execution failed");
    await expect(
      coordinator.runCheckWithActorGuard(input(B)),
    ).resolves.toMatchObject({
      failureKind: null,
    });
  });

  it("rejects a check assigned to a different actor before probing", async () => {
    const coordinator = new ActorHandoffCoordinator({
      hostId: "apex-local-mcp-separate",
    });
    const probe = vi.fn(async () => authenticated(A));
    await expect(
      coordinator.runCheckWithActorGuard(
        input(A, {
          expectedActorRef: B,
          probe,
        }),
      ),
    ).rejects.toThrow("Check must be bound to the expected opaque actor");
    expect(probe).not.toHaveBeenCalled();
  });

  it("rejects a blocked event rebound to a different actor during replay", async () => {
    const coordinator = new ActorHandoffCoordinator({
      hostId: "apex-local-mcp-separate",
    });
    const request = input(A, { probe: async () => authenticated(B) });
    const outcome = await coordinator.runCheckWithActorGuard(request);
    expect(outcome.failureKind).toBe("identity_mismatch");
    const events = outcome.events.map((event) =>
      event.kind === "decision" ? { ...event, actorRef: B } : event,
    );
    expect(reduceCheck(request.checkKey, events)).toMatchObject({
      complete: false,
      verdict: "unresolved",
      issues: [{ code: "assignment-mismatch" }],
    });
  });

  it("leaves an empty non-definitive proposal incomplete", async () => {
    const coordinator = new ActorHandoffCoordinator({
      hostId: "apex-local-mcp-separate",
    });
    const outcome = await coordinator.runCheckWithActorGuard(
      input(A, {
        execute: async () => ({
          observations: [],
          decision: { verdict: "not-tested" },
        }),
      }),
    );
    expect(outcome.result).toMatchObject({
      complete: false,
      verdict: "not-tested",
      observations: [],
    });
  });
});

describe("secret-free shared results", () => {
  it("derives stable, namespaced opaque actor references", () => {
    const accountId = "sample@example.invalid";
    const actor = createOpaqueActorRef(accountId);
    expect(actor).toMatch(/^actor_[0-9a-f]{16}$/);
    expect(actor).toBe(createOpaqueActorRef(accountId));
    expect(actor).not.toBe(createOpaqueActorRef(accountId, "C05"));
    expect(actor).not.toContain(accountId);
  });

  it.each([
    { credential: "fixture-secret" },
    { headers: { "Set-Cookie": "sid=fixture-secret" } },
    { context: [{ storageState: { origins: [] } }] },
    { details: "Bearer fixture-secret" },
    { details: "sessionStorage=fixture-secret" },
  ])("rejects nested secret material: %j", (value) => {
    expect(() => assertResultFreeOfSecrets(value)).toThrow(
      "Shared check data contains a secret",
    );
  });

  it("never publishes probe epochs and refuses a proposal carrying secrets", async () => {
    const coordinator = new ActorHandoffCoordinator({
      hostId: "console-toolboxd-unseeded",
    });
    const probe = async () => authenticated(A, "secret-epoch");
    const outcome = await coordinator.runCheckWithActorGuard(
      input(A, { probe }),
    );
    expect(JSON.stringify(outcome)).not.toContain("secret-epoch");
    expect(() => assertResultFreeOfSecrets(outcome.result)).not.toThrow();
    await expect(
      coordinator.runCheckWithActorGuard(
        input(A, {
          probe,
          execute: async () => ({ ...proposal(), cookies: ["fixture-secret"] }),
        }),
      ),
    ).rejects.toThrow("Shared check data contains a secret");
  });
});
