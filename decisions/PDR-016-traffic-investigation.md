# PDR-016: Retain traffic outside agent conversation

## Context

Browser activity produces many more HTTP exchanges than agent tool calls. Injecting network history into each tool response consumes context without establishing which exchange matters. HTTP response spills also lack a shared browser/network identity for investigation and findings.

## Decision

Capture is opt-in. Retain sanitized, owner-scoped exchanges outside the conversation and expose two bounded read tools. Reuse HTTP dispatch for replay, including current scope/action policy, credentials and rate accounting. Keep captures in the execution environment, outside findings and session evidence exports. Use them to investigate and validate behavior, never as retained Console finding attachments.

The first increment captures local browser and `http_request` exchanges. Injected backends explicitly supply their own optional capability. Standalone traffic CLI commands, `get_page` readability capture, Burp import/live history/Repeater, target proxy/CA routing, classic sandbox capture, and Console integration are deferred. There is no new agent, planner, or replay dispatcher. An on-demand runtime skill explains native investigation and bounded packet-tool use through existing commands; capture infrastructure and normalization remain host code, not model responsibilities.

## Consequences

- Background capture creates no model messages. Investigation consumes context only when the agent requests bounded metadata or content.
- Capture errors do not retry external effects. Missing, redacted, truncated and modified evidence remains explicit.
- Owner isolation also limits convenience: sharing authentication does not grant historical traffic. The host grants the finding judge read/replay access to its submitting worker's local captures; other child grants remain deferred. Injected hosts own their grants and durable retention policy.
- Browser body capture has declared coverage limits. Console capture adapters must keep archives in their sandbox without copying them to the runtime host or Console storage. Native capture does not observe shell commands or external scanners; the skill can guide explicit packet-tool capture. This feature does not provide universal packet capture.
- Byte budgets, source-fidelity tests and a real browser smoke test are the guardrails against context growth and pinned-MCP interface drift.
