---
name: Temporary Mitigations
description: "Reduce exposure now when the complete fix cannot be made in this change: it needs a schema change, a redesign, a vendor release, data that does not exist yet, or a maintenance window. Read this whenever your plan leaves any part of the finding open or relies on something you could not find."
tags:
  - security
  - remediation
---

# Temporary mitigations

An honest partial remediation: it closes the exposure today, and it says plainly what is still missing.

## When it fits

- The root cause needs something this change cannot include: a new column or table, a redesign, a release from a vendor, a migration during a freeze.
- Part of the finding can be fixed completely and part cannot.

If the complete fix is a reasonable change in this repository and nothing rules it out, make that fix instead. A large diff alone is not a reason to mitigate.

## Check what exists before you build on it

Read the schema, migrations, models and configuration for every table, column, role, service and setting your change uses. If the repository says that something is not there, it is not there. Do not assume that production differs, and do not write code against it in the hope that it does: that ships an outage under the name of a fix. What is missing is a finding of its own. It is the reason the complete fix has to wait, and the customer needs to hear it.

## What a good one contains

1. **Every affected path, handled one by one.** List each route, table or component the finding names, and decide for each: fixed completely, closed for now, or still open.
2. **Closed rather than open.** Where the data for a correct check does not exist, refuse access by default instead of leaving the path as it was. Keep the roles and jobs that have to keep working, and return a clear refusal, not an error.
3. **The cost.** What legitimate users lose until the lasting fix, so the customer can decide whether to accept it.
4. **Something that ships now.** No step that a constraint in the comments or knowledge entries rules out.
5. **Tests** for the closed paths and for the access that stays, when it is a code change.

## Say that it is temporary

- Permanence is `mitigation`, or `workaround` when the customer has to work differently. It describes the whole finding: one path that is closed for now makes the remediation a mitigation, even when the others are fixed for good.
- `longTermRecommendation` carries the lasting fix:
  - `change`: concretely what to add or change, and where, so that the rule is enforced in one place, and when this mitigation can be removed;
  - `category`: the kind of change that is, which may differ from this one's;
  - `reason`: why it was not done here.
- The PR description, and the steps when there are any, say what this change closes and what it does not, and name the lasting fix in a sentence.

## Leave out

- "Fixed" or "resolved" for a path that is only closed or limited.
- A draft of the lasting change, such as a migration, inside the patch. Describe it.
- A `longTermRecommendation` when the change already fixes the root cause.
