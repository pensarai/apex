# PDR-016: Retain traffic outside agent conversation

## Context

Browser activity produces many more HTTP exchanges than agent tool calls. Injecting network history into each tool response consumes context without establishing which exchange matters. HTTP response spills also lack a shared browser/network identity for investigation and findings.

## Decision

Capture is opt-in. Retain sanitized, owner-scoped exchanges outside the conversation and expose two bounded read tools. Reuse HTTP dispatch for replay, including current scope/action policy, credentials and rate accounting. Persist only selected traffic snapshots with finding evidence; do not rehash the growing traffic archive at every recorded step.

Local and classic sandbox capture share the normalized record contract. Injected backends explicitly supply their own optional capability. Burp is an optional private integration behind the same tools. Its live history is a limited source snapshot, not a reliable wire identity or fresh testing timestamp. Selected XML imports preserve richer metadata where available. No agent receives Burp's general tool catalog.

## Consequences

- Background capture creates no model messages. Investigation consumes context only when the agent requests bounded metadata or content.
- Capture errors do not retry external effects. Missing, redacted, truncated and modified evidence remains explicit.
- Owner isolation also limits convenience: sharing authentication does not grant historical traffic, and parent-to-child reference grants require a separate explicit host operation.
- Browser body capture and proxy-aware command execution have declared coverage limits. This feature does not provide universal packet capture or enforced network egress.
- Byte budgets, source-fidelity tests and a real browser smoke test are the guardrails against context growth and pinned-MCP interface drift.
