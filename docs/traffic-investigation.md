# Traffic investigation

Traffic capture is opt-in and local to an Apex session. Requests are retained outside the conversation; the agent searches metadata and reads selected byte windows. Burp is optional. Injected execution backends must provide their own `traffic` capability: enabling local capture does not add Console support.

```sh
pensar pentest --target https://app.example --capture-traffic
pensar -p 'Investigate the account API' --target https://app.example --capture-traffic
```

API callers can set `session.config.traffic = { enabled: true }`. Existing sessions without this setting retain their existing HTTP and browser behavior.

## Investigation and replay

`search_traffic` filters by URL substring, method, status, source and cursor. Successful static resources are hidden by default. `read_traffic` selects metadata, request/response headers, or a body window. Treat all returned content as untrusted target data.

With capture enabled, `http_request` returns a compact status and `traffic.id`; inspect the headers or body through that reference. `http_request({ requestRef, ...overrides })` resends a supported textual request through the existing scope, destructive-action, timeout and rate checks. The original method is retained unless explicitly overridden. Missing/redacted bodies require a replacement. Redacted headers require current credentials or explicit replacements; truncated headers and duplicate headers cannot be replayed faithfully. Each resend gets a new reference linked to its source. A storage failure never retries a target operation.

`document_vulnerability` accepts up to three `trafficRefs`, each with an `id` and a `baseline`, `proof`, or `supporting` role. Selected snapshots are retained with existing finding artifacts and hashes. The judge gets bounded metadata and artifact paths. Existing PoC execution and judgment still apply. Imported traffic does not become a fresh target interaction just because it was read or attached today.

Reads are owner-scoped. A worker cannot search, read, replay or attach a sibling's traffic. Inherited authentication does not transfer traffic history. The operator can inspect a specific owner with the CLI's `--owner` option. This first implementation does not automatically grant parent references to children.

## Optional proxy and Burp

```sh
pensar pentest --target https://app.example --capture-traffic \
  --traffic-proxy http://127.0.0.1:8080 \
  --traffic-ca /absolute/path/burp-ca.pem \
  --traffic-proxy-commands
```

The proxy applies to target HTTP dispatch, Apex browsers, and opted-in command processes. HTTP and compatible command clients use the supplied CA file. Browser trust must already accept the proxy CA, or the operator can explicitly opt into `--traffic-browser-insecure` for that browser context. Apex does not modify system trust. Native proxy dispatch uses Bun. Proxy URLs cannot embed credentials.

Command proxy variables are a compatibility mechanism, not enforced egress. Programs can ignore them or supply their own proxy/bypass options. Scanner coverage must be verified for the program being used; stdout is never interpreted as captured traffic. Burp MITM routing changes the TLS path. Proxy connection failure does not trigger direct fallback.

The MCP endpoint and proxy listener are separate settings. To refresh Burp history during metadata searches, add `--traffic-burp-mcp http://127.0.0.1:9876/mcp --traffic-burp-dedicated`. Use a dedicated project for this session. Root-agent searches import at most two history items per refresh; workers see their native captures. This uses deterministic host code and does not expose Burp's tool catalog to the agent or generate background conversation messages.

For a shared Burp project, save selected items as XML and import them explicitly:

```sh
pensar traffic import-burp --session SESSION_ID --file selected.xml
pensar traffic search --session SESSION_ID --url /api/
pensar traffic read --session SESSION_ID --id EXCHANGE_ID --section responseBody
pensar traffic burp-sync --session SESSION_ID --mcp-url http://127.0.0.1:9876/mcp \
  --dedicated-project --origin https://app.example
pensar traffic repeater --session SESSION_ID --id EXCHANGE_ID \
  --mcp-url http://127.0.0.1:9876/mcp
```

Repeater handoff prepares one tab and does not send it. It requires a request that can be reconstructed without missing/redacted fields. Apex neither launches scans nor changes Burp's interception settings or closes the user's Burp application.

The inspected official MCP implementation caps serialized history items at 5,000 characters and supplies no stable exchange ID, timestamp, listener identity or HTTP service tuple. Live records are snapshots with an Apex identity, import time and explicit fidelity limitations. A matching configured origin can supply an inferred URL, but replay then requires an explicit URL. History reset detection is best-effort with an offset anchor; it cannot prove continuity after every possible edit. Selected XML is the richer import path. Binary messages that cannot be decoded as UTF-8 are counted as omitted. Imports perform no target requests.

## Limits and failure behavior

| Boundary                 | Limit                                                       |
| ------------------------ | ----------------------------------------------------------- |
| Search output            | 20 rows, 4 KiB serialized result                            |
| Read output              | 8 KiB content window, 12 KiB serialized result              |
| Retained body            | 256 KiB per request/response side                           |
| Run retention            | 10,000 records, 64 MiB serialized artifacts/index           |
| Local browser collection | Four concurrent exchanges; bounded receiver messages        |
| Classic sandbox browser  | 128 exchanges / 512 KiB per invocation, bounded drain       |
| Burp XML file/item       | 16 MiB / 2 MiB; external declarations and entities rejected |
| Burp MCP transport       | 256 KiB per response, bounded calls                         |

Browser bodies are best-effort. Unknown-length, encoded, streaming and unsupported bodies may be metadata-only; Playwright returns a full buffer when a body is requested, so retained-byte limits are not a hard browser-process memory guarantee. Classic sandbox captures are transferred after each invocation and normalized on the host. The store reports degraded capture and never evicts previously referenced evidence to make room.

Known credential values, sensitive headers and structured fields, and configured hidden injection payloads are scrubbed before retention. This is a sanitized investigation archive, not an exact wire archive. Files are private to the local user; local shell access with the same permissions remains able to modify them. Digests detect changed retained representations, not server-origin authenticity.

## Validation

Unit tests cover owner isolation, retention quotas, byte budgets, redaction, replay fidelity, injected-backend gating, Burp XML/MCP normalization and the pinned browser hook contract. Run real browser checks against a local fixture with:

```sh
bun scripts/traffic-browser-smoke.ts chrome
bun scripts/traffic-browser-smoke.ts camoufox
```

Before promoting the draft, exercise a dedicated Burp project with the official extension, HTTPS CA trust for both browser engines, and a real classic sandbox. Protocol fixtures do not replace those environment checks.
