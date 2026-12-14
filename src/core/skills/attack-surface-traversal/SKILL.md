---
name: Attack Surface Traversal & Deep Testing
description: Traverse the structured V2 attack-surface artifact on disk (full topology, flows, controls, threats including indirect threats on domainless internal components) and drive exhaustive, evidence-backed testing
tags:
  - security
  - attack-surface
  - topology
  - pentest
  - threat-model
inputs:
  - name: artifactDir
    description: Path to the session attack-surface directory (defaults to <sessionRoot>/attack-surface)
    required: false
---

You have access to the full system attack-surface artifact on disk under `<sessionRoot>/attack-surface/`. Do NOT load the entire `topology.json` into context at once — query only the slices you need with `execute_command` (`jq`, `node -e`, or `python3`).

# Artifact Layout

- `index.json` — Compact manifest to read FIRST:
  - `authorizedTargets`: the ONLY live hosts/URLs authorized for network requests, with their `componentId`, `applicationId`, and objective counts.
  - `components`: every component in the system map, tagged with `scopeRole` (`authorized-target`, `reachable-internal`, or `context-only`), `hasDomain`, `reachabilityPaths`, `threatCount`, and `controlCount`.
  - `threats`: severity-sorted index (`critical` → `high` → `medium` → `low`) across the full topology, including indirect threats on domainless internal components and which authorized entry point can reach them.
  - `flows`: full directed edge list (`from`, `to`, `label`).
  - `stats`: totals for components, threats, controls, and flows.
- `topology.json` — Complete recon topology (boundaries, components, flows, controls with `protects` and `gaps`, threats with `scenario`, `attackSteps`, `preconditions`, `verification`, and `evidence`).
- `components/<file>.json` — Per-component slice (component details, its threats, its applied controls, and incoming/outgoing flows) for low-token lookups.

# Traversal Workflow

1. **Read `index.json` first** to map every authorized target, every reachable internal component, and every threat in priority order (`critical`, `high`, `medium`, `low`).
2. **Respect network scope strictly**:
   - Send network requests ONLY to hosts listed in `authorizedTargets` (and any member hosts in your structured System Scope).
   - Components tagged `reachable-internal` (e.g., background workers, queues, internal APIs, databases with no domain) MUST be tested **indirectly** by driving inputs through the upstream authorized entry points shown in `reachabilityPaths`. Never probe internal/private hostnames directly.
   - Walk `flows` in **both directions** when tracing reachability: a worker often pulls from a queue (`entry-app → queue ← worker`) rather than receiving a direct push edge.
3. **Inspect component slices before testing a threat**:
   - Read `components/<file>.json` (or query `topology.json` with `jq`) to retrieve the threat's `entryPoint`, `scenario`, `attackSteps`, `preconditions`, `verification`, `evidence`, and every `control` whose `appliesTo` covers the component or its boundary.
   - Pay special attention to `control.gaps` and `component.trustAssumptions` — these point directly to where defenses fail or where an internal component trusts upstream input without re-validation.
4. **Orchestrator fan-out discipline**:
   - Ensure EVERY threat assigned to your scope — including indirect threats on domainless reachable components — gets a dedicated deep worker investigation with concrete entry-point URLs, component slice path, control gaps, and verification criteria in `context`.
   - Use the final "chain & explore" worker to chain partial weaknesses across connected components (e.g., upload/webhook/agent-message on an edge app → async parser/worker → internal service/metadata/storage).

# Deep-Testing Protocol

Drive exhaustive, creative, multi-angle testing on every threat — never stop at a single probe:

- **Reach the real handler first**: If a probe returns `400`, `415`, `422`, CSRF failure, missing required field, or schema/routing error, the payload did NOT reach the target logic. Inspect the live UI/JS/API schema, repair the request (headers, multipart boundaries, content types, auth cookies, CSRF tokens, valid IDs), and retry until the intended handler processes the payload.
- **Test across payload classes & parser differentials**:
  - For file upload / document / parser threats (e.g. RCE, SSRF, XXE, path traversal, template injection, polyglots): test multiple file formats, double extensions, MIME/extension mismatches, polyglot payloads, archive/zip-slip/symlink payloads, SVG/HTML/XML/PDF/Office external entity & SSRF payloads, filename traversal, and out-of-band callbacks when available.
  - For async worker / queue / webhook / LLM-agent flows: confirm the uploaded file, message, or job was actually enqueued AND processed (poll status endpoints, read rendered output/artifacts, check callback hits or timing/error side-channels) rather than stopping at a `200`/`202` upload response.
  - For authz / IDOR / RBAC / multi-tenant threats: test unauthenticated, cross-user, cross-tenant, role-downgrade, HTTP method override, batch/GraphQL/SSE/RSC/WebSocket variants, and parameter pollution.
  - For injection / SSRF / deserialization / business-logic threats: test multiple encodings, bypass variants, alternate parameters/headers/JSON types, race conditions, and second-order sinks.
- **Chain across boundaries**: When an edge component accepts input that flows to a downstream internal component, test whether sanitization applied at the edge is bypassed after transformation, decoding, or asynchronous re-parsing downstream.

# Strict Evidence & Verdict Discipline

- **NEVER mark an objective `not-vulnerable` unless you observed concrete evidence that a valid, well-formed payload actually reached and was processed by the intended target handler/logic and the control held.**
- If a request was rejected by unrelated validation, auth/CSRF errors, missing prerequisites, timeouts, or an unverified async boundary where you could not observe whether the downstream worker executed the payload, you MUST mark the objective `not-tested` with `completed: false` and explain the exact blocker and what was vs. was not reached.
- **Orchestrator honesty**: Never claim in your final summary that a threat was "thoroughly tested" or "clean" beyond what the worker's actual tool responses proved. If a worker only sent malformed probes or could not reach the downstream path, report it as untested/inconclusive.
