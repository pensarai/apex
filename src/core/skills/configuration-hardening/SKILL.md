---
name: Configuration and Cloud Hardening
description: "Remediate a finding by changing a setting: application or framework configuration, IAM, storage and network exposure, TLS, headers, CORS. Read this when the weakness is a value that is set wrong, in this repository or in a cloud account, rather than a flaw in the code's logic."
tags:
  - security
  - remediation
---

# Configuration and cloud hardening

The code or platform already supports the safe behaviour, and a setting turns it off or leaves it too open.

## Pick the category by where the setting lives

- `configuration`: the value is in a file in this repository, including infrastructure code kept here. Edit it.
- `cloud_infrastructure`: the value is in a cloud account or platform that this repository does not manage. Change no files and give steps.
- `manual_procedure`: no setting to change, but something a person has to do, such as rotating a leaked credential or removing an account.

Find the file or resource that sets the value for the affected environment. A default elsewhere may be overridden, and a change to the wrong layer does nothing.

## What a good one contains

1. **The exact change.** The setting, its current value and its new value. Use the narrowest value that keeps the application working: named origins, principals, ports or paths, not wildcards.
2. **Where the new value comes from.** A comment, a knowledge entry, the code or the documentation. If nothing establishes it, do not guess. Put it in `requiredInputs` with how to find it.
3. **Only the affected environment.** Leave environments that are open on purpose alone, and say that you did.
4. **What depends on it.** Who relies on the open value today and what stops working for them. This is the operational impact.
5. **Order and rollback**, when a wrong value can lock people out or cut traffic: add the new access before removing the old, and say how to undo the change.
6. **Confirmation.** A request or command for the attack, which must now be refused, and one for the normal case, which must still work.

For a change in an account, say which resource it applies to only when the context identifies it. Otherwise name the resource as an input, and give a command or a place to look that finds every affected one. Do not assume a cloud provider from the language or framework. Describe the setting neutrally, then add labelled examples for providers you have evidence of.

## Permanence

`fix` when the setting was the root cause. `mitigation` when it only limits what an attacker gains from a flaw that remains: give the fix for that flaw as `longTermRecommendation`.

## Leave out

- New application code that repeats what the setting already controls.
- Unrelated hardening. Mention it in one line if it matters, and do not make the change.
- Secret values. Refer to them by name.
