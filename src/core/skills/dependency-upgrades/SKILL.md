---
name: Dependency Upgrades
description: "Remediate a finding by moving a vulnerable package, base image or runtime to a fixed version. Read this when the flaw is in third-party code the repository pulls in, directly or through another package."
tags:
  - security
  - remediation
---

# Dependency upgrades

The flaw is in third-party code, so the remediation is the version that fixes it. Category `dependency_upgrade`.

## When it fits

- The advisory names a fixed version and the repository resolves an older one.
- Check which version the lockfile resolves, not only the range in the manifest.

If no fixed version exists, it does not fit. Consider replacing the package, turning off the vulnerable feature, or limiting its input, and mark that as a `workaround` or `mitigation`.

## What a good one contains

1. **The smallest fixed version** on the major version in use. Read the advisory for the exact number, and when it lists several issues take the version that fixes all of them. Go to a new major only when no fixed version exists on the current one, and say so.
2. **The repository's own pinning style.** Exact stays exact, a range stays a range. Follow any policy in the project instructions, comments or knowledge entries.
3. **The right place.** For a transitive package, upgrade the direct dependency that brings it in. Use an override or resolution only when no release of the parent has the fix, and say when to remove it.
4. **Every copy.** Other workspaces, manifests, vendored files and images that pin the same package.
5. **What may break.** Read the release notes between the two versions and compare them with how this repository calls the package. Name the options and functions it uses.

## The lockfile

Update it with the package manager when that can run. When it cannot, for example without network access, say so in the PR description and give the exact command that refreshes it before merging. Never invent an integrity hash.

## Permanence

`fix` when the new version contains the vendor's fix.

## Leave out

- Other upgrades, even when they look overdue.
- Sanitizers, input limits or wrappers next to the upgrade. The upgrade is the fix.
- Refactoring that the new version does not require.
