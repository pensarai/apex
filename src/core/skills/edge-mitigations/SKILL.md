---
name: Edge Mitigations
description: "Remediate a finding with a rule at the edge (WAF, CDN, reverse proxy, API gateway, rate limit). Read this when the vulnerable component is not in the repository, its requests never reach the repository's code, or traffic has to be blocked before the real fix can ship."
tags:
  - security
  - remediation
---

# Edge mitigations

A rule in front of the vulnerable component that stops the attack before it arrives. Category `edge_mitigation`, no files changed.

## When it fits

- The vulnerable component is a vendor product, an appliance or a service whose source is not in this repository.
- Its requests do not pass through this repository's code. Trace the route from the documentation, routing and deployment files before you decide. Code added here protects nothing until someone reroutes traffic, so it is not the remediation, even when it would be easy to write.
- The code can be fixed, but not soon enough, and the attack has a shape a rule can recognise.

It does not fit when the code is here and can be fixed now, or when a malicious request looks the same as a legitimate one, as in most authorization flaws. Say so and choose another category.

## What a good one contains

Describe the rule by what it must do, so that it can be built on any product:

1. **Scope.** The host, path, method and parameter it applies to, as narrow as the finding allows. A rule on every request breaks unrelated traffic.
2. **Condition.** Exactly what to block, written out as a pattern or a list. Prefer allowing the known-good form of a value over listing bad ones. Cover every variant in the evidence: decode the value until it stops changing before matching, or match the raw, encoded and double-encoded forms. Edge products differ in how often they decode, so state which forms have to be blocked.
3. **Action.** Block, challenge or rate limit, and the response the client gets.
4. **What keeps working.** Check the condition by hand against the legitimate values in the evidence, comments and knowledge entries, and list those values.
5. **Bypass.** Whether the component can be reached without passing the edge, and how to close that path.
6. **Rollout.** Run the rule in count or log mode on real traffic first, then switch it to block, and how to turn it off.
7. **Confirmation.** One request per attack variant that must now be blocked, and one legitimate request that must still succeed.

## The provider

You rarely know which product is at the edge. It is an input, never a requirement: list it in `requiredInputs` with how to find it out, such as response headers, DNS records or the platform team. Never infer it from the application's hosting. You may add a snippet for a named product as a labelled example after the neutral description. The steps must still make sense with the example removed.

## Permanence

`mitigation`: the component is still vulnerable behind the rule. Give the lasting fix, such as the vendor release or the code change, as `longTermRecommendation`, with when the rule can be removed. Name it in the steps and in the PR description too.

## Leave out

- Application code, proxies or middleware written to stand in for the rule.
- Hostnames, addresses, rule ids or account ids you made up.
- Any claim that the vulnerability is fixed.
