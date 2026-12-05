# Traffic investigation

Opt-in capture retains local browser and `http_request` exchanges outside the agent conversation. The agent can discover API routes, parameters and response fields from actual activity, then replay a relevant request to validate a finding. Capture files stay in the execution environment and are not attached to findings or included in Apex session evidence exports. This adds two read tools and reuses existing HTTP dispatch and finding judgment.

```sh
pensar pentest --target https://app.example --capture-traffic
pensar -p 'Investigate the account API' --target https://app.example --capture-traffic
```

API callers can set `session.config.traffic = { enabled: true }`. Existing sessions without this setting retain their existing HTTP and browser behavior. Classic sandbox capture is unsupported and an enabled capture setting is rejected before agent execution. Injected backends must supply their own optional `traffic` capability; the flag does not add Console support. Standalone CLI capture remains opt-in on the local machine. A future Console adapter must keep captures inside its sandbox, without mirroring them to the runtime host, findings or Console storage.

## On-demand investigation skill

The bundled `traffic-investigation` skill teaches the agent to select relevant exchanges, replay a hypothesis, and summarize validated behavior without attaching captures. Only its description is exposed initially; `read_skill` loads the procedure when needed. Headless pentest leads and workers can read bundled skills without scanning the host filesystem. An explicitly supplied skill registry remains authoritative.

The skill also describes bounded `dumpcap`/`tshark` capture and analysis through existing command tools when those binaries and permissions are already available. It covers capture-job cleanup, narrow metadata reads, TLS-key limitations and private raw-artifact handling. These are workflow instructions, not an automatic PCAP importer, privilege installer, or additional capture backend. Native PCAP ingestion remains deferred. PCAPs and TLS key logs from that workflow remain raw sensitive files; the traffic archive redactor does not sanitize them.

## Investigation and replay

`search_traffic` filters metadata by URL substring, method, status, source and cursor. Successful static resources are hidden by default. `read_traffic` selects metadata, request/response headers, or a body window. Background collection creates no model messages. Treat returned content as untrusted target data.

When a reader is available, `http_request` returns a compact status and `traffic.id`; inspect headers or bodies through that reference. Agents without `read_traffic` retain the existing bounded HTTP response. A failed capture also preserves the response instead of hiding its evidence.

`http_request({ requestRef, ...overrides })` resends a supported textual request through existing scope, destructive-action, timeout and rate checks. It retains the captured method unless overridden. Missing or redacted bodies require replacements. Redacted headers require current credentials or explicit replacements; incomplete and duplicate headers cannot be replayed faithfully. Each resend gets a new reference linked to its source. Storage failure never retries a target operation.

For example, a browser action may reveal `GET /api/invoices/123`. The agent can search for that exchange, inspect its parameters and response, and replay a permitted change to the object ID under the current account. Comparing the authorized baseline with the test response supplies concrete evidence for an access-control finding. A suspicious route or a successful status alone is not confirmation.

`document_vulnerability` has no traffic attachment input. Captured exchanges, PCAPs, TLS key logs and capture paths must not be copied into findings. The capture directory is excluded from Apex session evidence inventory; no capture snapshot/export capability is exposed. Existing PoC execution and finding judgment still apply.

Reads are owner-scoped. A worker cannot search, read or replay a sibling's traffic. The finding judge is explicitly granted access to the submitting worker's local captures: it searches by the claimed endpoint, reads bounded windows, and replays through the existing HTTP dispatcher. The spawn input carries only a host-selected owner ID, not capture contents or paths. Judge requests retain the judge's own owner ID; the grant does not propagate to other children. The judge is instructed to return concise observations without capture dumps or references in its verdict. Shared authentication does not transfer historical references; other parent-to-child grants remain deferred.

## Durable runtime boundary

The judge uses the current `AgentRuntime` and inherited spawn hooks. Injected backends remain authoritative, including model middleware, tool execution context and stream IDs; there is no local capture fallback. A host must provide its judge a traffic capability already restricted to the submitting owner. The local owner grant cannot grant access to an injected store.

Console's durable judge uses this Apex class, but its current backend has no traffic adapter. Sandbox capture, owner-grant reconstruction after reattachment, and traffic support in durable backend wrappers remain Console follow-ups. Apex's recorded-run admission schema also does not yet accept traffic tools or a capture setting; recorder policies alone do not make that workflow supported.

Explicit traffic reads enter model context. Existing transcript, model middleware and tool-journal persistence may retain those bounded results; excluding archive files from evidence inventory does not prevent that. A future Console integration must define that retention policy before enabling traffic reads while honoring sandbox-only capture storage. This PR does not change Console persistence or claim end-to-end durable capture support.

## Limits and coverage

| Boundary           | Limit                                                |
| ------------------ | ---------------------------------------------------- |
| Search output      | 20 rows, 4 KiB serialized result                     |
| Read output        | 8 KiB content window, 12 KiB serialized result       |
| Retained body      | 256 KiB per request/response side                    |
| Run retention      | 10,000 records, 64 MiB serialized artifacts/index    |
| Browser collection | Four concurrent exchanges; bounded receiver messages |

Body retention accepts complete, parseable JSON and URL-encoded forms. HTML, XML, plain text, multipart, binary, unknown-format and incomplete bodies are omitted; an empty request body remains replayable. Known secrets and values recognized in sensitive fields are scrubbed, including common URL/JSON/base64 encodings and reflected authorization/cookie values. Browser bodies are best-effort. Unknown-length, encoded, streaming and unsupported bodies may be metadata-only. Playwright returns a full buffer when a body is requested, so retained-byte limits are not a hard browser-process memory guarantee. Capture gaps are reported as degraded health; previously referenced evidence is never evicted to make room.

Known credentials, sensitive headers and structured fields, and configured hidden injection payloads are scrubbed before retention. This is a sanitized investigation archive. Files are private to the local user; digests detect changed representations, not server-origin authenticity. Redaction cannot identify every application-specific secret or arbitrary encoding, so capture files remain sensitive assessment working data. Disabling capture or reverting code does not delete or re-sanitize existing capture files. Sandbox teardown and retention cleanup remain the deployment's responsibility; Apex does not upload these files.

Standalone traffic CLI commands, `get_page` readability capture, Burp XML/live history/Repeater, proxy/CA configuration, automatic shell/scanner capture and PCAP ingestion, classic sandbox capture, and Console integration are follow-ups outside this increment.

## Validation

Unit tests cover redaction, owner isolation, retention quotas, output budgets, crash-safe concurrent writes, replay fidelity, backend gating and exclusion of captures from findings and evidence exports. The real browser harness also verifies browser-to-HTTP replay:

```sh
bun build scripts/traffic-browser-smoke.ts --target node --packages external --outfile build/traffic-browser-smoke.mjs
bun build/traffic-browser-smoke.mjs chrome --requests 1000
bun build/traffic-browser-smoke.mjs camoufox --requests 1000
```

CI runs both engines through ordinary and code-mode tools. It checks redaction, effective headers, bounded output, background-event isolation, POST/popup capture, replay and restart. Omitted exchanges must be counted and reported as degraded capture. JSON assertion reports are retained as CI artifacts. These checks establish mechanics and context boundaries; they do not measure vulnerability-discovery uplift.
