# Check identity and lifecycle (v1)

A check identifies one assigned question. It is not a workflow launch, an
execution attempt, a finding, or a report. The shared contract is exported as
`@pensar/apex/checks`; both hosts can use it without changing existing results
or starting an execution.

## Records

| Record       | What it binds                                                                                                                                            |
| ------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Check        | Its version and stable check ID; scoped target, resource, operation, actor, revision, preconditions, and objective.                                      |
| Attempt      | Start or finish of a try, identified by its check ID and attempt ID. An unchanged retry gets a fresh attempt ID; replay or resume uses the original one. |
| Observation  | An evidence receipt identified by its event ID, with the check ID of what was actually observed, the attempt ID, and the supported verdict.              |
| Decision     | The check and attempt, the proposed verdict, and exact observation IDs for a definitive verdict or a policy reason for an exclusion.                     |
| Report state | The check and opaque report ID, with a generation state independent of execution and verdict.                                                            |

To derive the key, hash the UTF-8 JSON encoding of
`[1, targetId, resourceId, operationId, actorId, revision, preconditions, objectiveId]`
with SHA-256, and prefix the lowercase hex digest with `check:v1:`. Preconditions
are deduplicated and sorted by JavaScript string order before encoding. All
other strings are opaque and compared exactly. Use stable, scope-qualified IDs,
not display names, URLs with secrets, or raw credentials. Changing the
assignment always requires deriving its key again.

The producer must bind evidence to independently observed assignment metadata.
Copying the intended check ID onto unverified evidence defeats that boundary.
A receipt represents evidence already classified by the producer: for example,
`denied` means a definitive rejection with the correct identity and positive
controls, not missing credentials. This module checks structural bindings, not
the authenticity of observations or the correctness of the producer's policy.

## Ordered projection

Supply validated v1 events in authoritative source order, not transport arrival
order; the reducer does not sort or infer missing records. Events have a stable
event ID within the stream and carry the check ID. Projection starts with
`unresolved`, no attempts, and no reports.

| Input                                             | Effect                                                                                                                                                                  |
| ------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Exact replay of an event ID and record            | No change. If an ID is reused for a different record, retain the first and record a conflict. Non-report event ID conflicts prevent completion.                         |
| Event for a different check                       | Record an assignment mismatch and ignore the event.                                                                                                                     |
| Attempt starts / finishes                         | Start a new attempt or finish the named existing attempt. An attempt cannot start or finish twice under a different event ID. Finishing it does not decide the check.   |
| Observation for a known attempt                   | Retain the receipt even after the attempt finishes. Opposing observations are retained and surfaced as a conflict, not resolved by recency.                             |
| Definitive decision (`verified` / `denied`)       | Every cited observation must already exist and support the decision's check, attempt, and verdict. Otherwise record an evidence mismatch and do not apply the decision. |
| `blocked` / `not-tested`                          | Explicit, non-completing verdicts. Missing evidence does not imply either.                                                                                              |
| `excluded`                                        | A resolved policy disposition with its reason, not a verified or denied observation.                                                                                    |
| Subsequent decision                               | The first resolved decision is retained; a different resolved verdict records a conflict. A non-resolving decision cannot erase it.                                     |
| Report `generating` / `ready` / `failed`          | Latest ordered state for that report ID; a report is not required to complete a check.                                                                                  |
| Legacy, unsupported, or inconsistent check record | Read as unknown and incomplete without synthesizing identity or a verdict. The input does not need to be rewritten.                                                     |

Observations and decisions for attempts that have not started are ignored with
a diagnostic. A check is complete only when it has a resolved decision without
a conflict. A retained decision on a conflicted check is historical, not a
completed result.

The synthetic [golden vectors](../src/core/checks/fixtures/v1.json) exercise
both identity and projection. Use the same vectors from a pinned Apex checkout
for host conformance; do not copy them into another repository.
