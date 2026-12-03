# MCP Sentinel — Technical Specification (v2)

**Read this before starting a new module.** It describes *how* the system is designed: architecture, contracts, policy format, check algorithms, the sandbox design and the demo. *What* must be built (requirement IDs, acceptance criteria, status) is in [REQUIREMENTS.md](REQUIREMENTS.md); *when* is in [PLAN.md](PLAN.md).

---

## 1. Summary

**Pitch:** MCP Sentinel proves one user's AI agent can't reach another user's (or another company's) data through your MCP server. Deterministic, offline, CI-ready.

**v1 → v2 shift.** v1 was a general "API & MCP posture auditor" (role matrix + tool pinning). Research in December 2026 showed that both static tool scanning and OAuth front-door testing are crowded. v2 keeps v1's checks as a foundation and focuses on the gap nobody tests deterministically: **whether the end user's identity survives the hop Agent → MCP server → backend API.**

---

## 2. Problem

### 2.1 The hop

```
Agent (Bob) ──Bob's token──▶ MCP server ──? identity ?──▶ Backend API ──rows──▶ back to Bob
```

The MCP server is a new trust boundary. Four ways identity breaks there:

| Failure | What happens | Real-world example |
|---|---|---|
| **Confused deputy / token passthrough** | MCP server calls the backend with its own service credentials (or a token not meant for it), so backend checks see "service", not "Bob" | CVE-2026-111771 (official TS SDK could not verify token audience); MCP spec forbids token passthrough |
| **Cross-tenant over-sharing** | A list/search tool returns rows from other tenants; status is 200 | Asana MCP server (June 2025), ~1,000 organisations |
| **Session not bound to the user** | A session ID created by Alice works with Bob's token | CVE-2026-52869 (official Python SDK < 1.27.2) |
| **Credential exposure through the MCP layer** | Tokens or secrets readable through tool responses | Mittwald (Oct 2026), 56 customer projects |

### 2.2 Why current tools miss it

- Leaks come back as **HTTP 200**: status-code checks see success.
- Tool scanners (Snyk Agent Scan, Cisco mcp-scanner) analyse descriptions, not authorization behaviour per user.
- OAuth testers (mcp-authlab, authgent, MCPJam) stop once a token is accepted.

### 2.3 Our edge

Sentinel **calls the target as each role**, through REST and MCP, and judges results with code: status rules, forbidden fields, **row ownership**, **REST↔MCP parity** and **session/audience probes**. The evidence is concrete (row IDs, field names, the identity the backend saw).

---

## 3. Architecture

```
┌────────────────────┐   JSON REST + SSE   ┌─────────────────────────────────────────┐
│ Dashboard :3000    │ ◀─────────────────▶ │ Engine :8080 (Go)                       │
│ Next.js + Tailwind │                     │  cmd/audit  run | serve                 │
└────────────────────┘                     │  internal/api  ─▶ internal/scan          │
                                           │     planner · matrix · inspector · probes│
                                           │     report · remediate · store (SQLite)  │
                                           └───────────────┬─────────────────────────┘
                                                           │ HTTP as each role
                                  ┌────────────────────────▼────────────────────────┐
                                  │ Target :4000 — sandbox (or your system)         │
                                  │  /mcp (MCP server) ──backend-client──▶ /api/*   │
                                  │  /oauth/token, /.well-known/...                 │
                                  │  /debug/* (demo controls, never scanned)        │
                                  └─────────────────────────────────────────────────┘
```

**Hard rules:** everything binds `127.0.0.1`; no cloud calls; no LLM in verdicts; engine and dashboard share nothing but the JSON/SSE contract (§5).

### 3.1 Scan pipeline (`internal/scan.Run`)

1. `policy.Load` (validates roles, rules, `row_owner`, `parity_with` links and probe blocks) + `openapi.Load`.
2. `mcp.Client.Connect` as `mcp.pin_with_role` → `ListTools`.
3. `planner.Build` → explicit rules, `auto-*` rules, coverage notes; skips unsafe REST methods and MCP tools not annotated `readOnlyHint: true` unless `unsafe: true`.
4. In parallel:
   - `inspector.Inspect` (pin / drift / new / removed) + `inspector.Hygiene` (poisoning, hints, undeclared tools).
   - `matrix.Runner.Run` (bounded pool, rate limit, one MCP session per role). Each rule is evaluated by `matrix.Evaluate` (status verdicts, forbidden fields, row ownership) and streamed the moment its last check returns. After all rules: `matrix.Parity` for every MCP rule with `parity_with` (`DELEGATION_BYPASS`).
5. Identity probes, if configured: `probes.SessionBinding` (`probes.session_binding`) and `probes.Audience` (`target.oauth`). Their results are matrix cells too.
6. `report.Score`, `report.OwaspSummary` → `store.SaveScan` → output (table, `--details`, JSON; `report.Markdown` via the API).
7. Every step emits `model.Event` through `Options.OnEvent`, which `audit serve` forwards to SSE.

### 3.2 Verdict rules (deterministic)

| Expectation | Pass when | Otherwise |
|---|---|---|
| `allow` | status 2xx | `FAIL` → `POLICY_MISMATCH` (low) |
| `deny` | status 401, 403 or 404 | `FAIL` → `AUTHZ_VIOLATION` (rule severity) |
| any | — | non-2xx/401/403/404 status or transport error → `ERROR` (never pass); any error → grade `INCOMPLETE`, exit 2 |

Extra checks on top of the verdict:
- **Forbidden fields:** a forbidden key anywhere in the JSON (including error bodies) for a denied role → `DATA_LEAK`.
- **Key overlap:** reported as evidence ("shares 7/7 JSON keys with admin's response").
- **Row ownership:** see §6.1.

For MCP, the "status" is taken in this order (`matrix.FromCallResult`):
1. `structuredContent.status` if the tool publishes it (the sandbox does);
2. otherwise `isError: true` counts as 403 (deny) and success as 200;
3. a transport-level HTTP 401/403 is kept as that status;
4. any other error is `ERROR`.

### 3.3 Scoring

Start at 100; for each affected **resource** (rule ID, or category+resource for tool findings) subtract once at its worst severity: critical 20, high 10, medium 5, low 2, info 0. Floor 0. Grades: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 50, F. Weights are a heuristic for prioritisation.

---

## 4. Policy format (`roles.yaml`)

### 4.1 v1 (implemented)

```yaml
version: 1
target: { base_url: http://localhost:4000, mcp_url: http://localhost:4000/mcp, openapi: ./openapi.yaml }
roles:
  admin:           { description: ..., auth: { type: bearer, token: admin-token } }
  unauthenticated: { auth: { type: none } }
rules:
  - id: rest-invoice-owner-only
    title: Invoices readable only by owner or admin
    resource: { kind: rest, method: GET, path: "/api/invoices/{id}" }   # or { kind: mcp_tool, name, arguments }
    params: { id: inv-1001 }
    expect: { admin: allow, user_a: allow, user_b: deny, unauthenticated: deny }
    forbidden_fields: [customer, amount_cents]        # leak if seen by a denied role
    forbidden_fields_all_roles: [salary_cents]        # leak if seen by anyone
    severity: high
    owasp_mcp_id: MCP07
    remediation_hint: ...
    unsafe: false                                     # required true for non-GET / destructive
mcp:
  pin_with_role: admin
  pinned_tools: [...]
  drift: { severity: critical, owasp_mcp_id: MCP03 }
  hygiene: { destructive_tools_require_hint: true, flag_description_patterns: [...] }
```

### 4.2 v2 additions (implemented in Phase 4)

```yaml
target:
  oauth:                                  # enables the audience probe
    token_url: http://localhost:4000/oauth/token
    resource: http://localhost:4000/mcp
    foreign_resource: http://localhost:4000/other-api
    client_role: user_b                   # identity used to mint tokens
    tool: whoami                          # call this tool with each token (servers with open tools/list)

roles:
  user_a: { auth: { type: bearer, token: user-a-token }, attrs: { tenant: acme,   user_id: u-alice } }
  user_b: { auth: { type: bearer, token: user-b-token }, attrs: { tenant: globex, user_id: u-bob } }

rules:
  - id: rest-search-invoices
    resource: { kind: rest, method: GET, path: "/api/invoices/search" }
    expect: { admin: allow, user_a: allow, user_b: allow, unauthenticated: deny }
    row_owner: { field: tenant_id, equals_role_attr: tenant, exempt_roles: [admin] }    # every returned row must match the caller

  - id: mcp-search-invoices
    resource: { kind: mcp_tool, name: search_invoices, arguments: { q: "" } }
    expect: { admin: allow, user_a: allow, user_b: allow, unauthenticated: deny }
    row_owner: { field: tenant_id, equals_role_attr: tenant, exempt_roles: [admin] }
    parity_with: rest-search-invoices                            # MCP must not grant more than REST

probes:
  session_binding: { mcp_url: http://localhost:4000/mcp/stateful, owner_role: user_a, attacker_role: user_b, tool: whoami }
```

**Validation:** `equals_role_attr` must exist on every role that is expected to `allow` (roles without the attr, e.g. admin, are exempt via `row_owner.exempt_roles`); `parity_with` must point to an existing `rest` rule; the probe roles must exist.

---

## 5. Engine API contract (`audit serve`, implemented in Phase 2)

Start with `audit serve --policy ../sandbox/roles.yaml --sandbox-url http://localhost:4000`. Base URL `http://127.0.0.1:8080`; the server refuses non-loopback `--addr`. JSON everywhere. One scan at a time; the policy and scan options come from the server's flags.

**Origin rules:** CORS allows only `--origin` (default `http://localhost:3000`). A state-changing request (`POST`) carrying any other `Origin` gets `403 origin_not_allowed`, so a website open in your browser can't start scans or flip demo toggles. Requests without `Origin` (curl, CI) are allowed.

| Method & path | Request | Response |
|---|---|---|
| `GET /api/health` | — | `200 { "ok": true, "scan_running": false, "scan_id": "" }` |
| `POST /api/scans` | optional `{ "repin": true }` to accept the current MCP manifest as the new baseline | `202 { "id": "scan-…" }` · `409 { "error": "scan_running", "id": "…" }` |
| `GET /api/scans` | `?limit=50` | `200 [ { "id", "status": "running"\|"done", "started_at", "finished_at", "score", "grade", "finding_counts": {"critical":3,…} } ]`, running scan first, then newest first |
| `GET /api/scans/:id` | — | `200 ScanResult` · `409` while running · `404` |
| `GET /api/scans/:id/stream` | `Accept: text/event-stream` | SSE (below) |
| `GET /api/scans/:id/report.md` | — | `200 text/markdown`, `Content-Disposition: attachment` |
| `GET /api/tools` | — | `200 [ToolReport]` from the latest saved scan (`[]` before the first scan) |
| `POST /api/demo/rug-pull` | — | → sandbox `POST /debug/rug-pull` |
| `POST /api/demo/restore` | — | → sandbox `DELETE /debug/rug-pull` |
| `POST /api/demo/patch` | — | → sandbox `POST /debug/mode {"mode":"patched"}` |
| `POST /api/demo/vulnerable` | — | → sandbox `POST /debug/mode {"mode":"vulnerable"}` |
| `GET /api/demo/state` | — | → sandbox `GET /debug/state` |

The demo routes exist only when `--sandbox-url` is set and are a fixed allowlist: nothing else under `/debug` is reachable. The sandbox's response status and body are passed through; `502 sandbox_unreachable` if it is down.

### 5.1 SSE stream

```
event: scan_started
data: {"type":"scan_started","scan_id":"scan-20261203T103423Z-13964c"}

event: tools_listed
data: {"type":"tools_listed","scan_id":"…","message":"5 tools"}

event: cell
data: {"type":"cell","scan_id":"…","cell":{"rule_id":"rest-invoice-owner-only","resource":"GET /api/invoices/{id}","role":"user_b","expected":"deny","status":200,"verdict":"FAIL"}}

event: finding
data: {"type":"finding","scan_id":"…","finding":{ …Finding… }}

event: scan_finished
data: {"type":"scan_finished","scan_id":"…","message":"score 20"}
```

On connect to a **running** scan the server sends every event so far, then follows live, and closes after `scan_finished`. A **finished** scan's stream is rebuilt from the saved `ScanResult` in the same order (`scan_started`, `tools_listed`, cells, findings, `scan_finished`) and closes; no separate events table is needed. If a scan can't run at all (bad policy, failed save), the stream carries one `scan_failed` event with the error in `message`, and the next scan can start immediately. A client that falls more than 1,024 events behind is dropped so it can't stall the scan; it receives a final `stream_lagged` event and should reconnect, which replays the scan from the start. A heartbeat comment (`: ping`) every 15 s keeps connections open. Cells arrive per rule as each rule finishes, so slow endpoints don't hold back the matrix.

### 5.2 Data models

The JSON field names in `engine/internal/model/model.go` **are** the contract (`Finding`, `Change`, `Cell`, `ToolReport`, `Target`, `ScanResult`, `Event`). Dashboard types in `dashboard/lib/types.ts` mirror them exactly. Field lists: [REQUIREMENTS §5.2](REQUIREMENTS.md#52-data-models-engine-internalmodel-json-is-the-api-contract). v2 adds to `Finding` an optional `evidence` object:

```jsonc
"evidence": {
  "rows_foreign": ["inv-1001", "inv-1002"],     // CROSS_TENANT_LEAK (Acme rows returned to Bob)
  "hop": [                                        // shown in the Identity Hop view
    { "hop": "agent → mcp",            "identity": "user_b" },
    { "hop": "backend authorized as",  "identity": "svc-mcp" }
  ]
}
```

For row ownership and parity findings, `hop` is filled only when the target reports the identity it authorized (`X-Effective-Principal` on REST, `structuredContent.effective_principal` on MCP). The session probe always fills a three-step chain (`session created by` → `request authenticated as` → `served as`). Hop data is **display evidence only** and never affects a verdict.

### 5.3 SQLite schema

`scans(id PK, started_at, finished_at, base_url, mcp_url, policy_path, score, grade, result_json)` — `result_json` holds the full `ScanResult` including drift diffs, `findings(scan_id FK, …all Finding fields except diff)`, `matrix_cells(scan_id FK, rule_id, resource, role, expected, status_code, verdict, detail)`, `tool_baselines(target, tool_name, sha256, canonical_json, pinned_at; PK target+tool_name)`.

---

## 6. Check algorithms

### 6.1 Row ownership → `CROSS_TENANT_LEAK`

1. For a cell whose role is expected to `allow`, got 2xx and is not in `row_owner.exempt_roles`, walk the JSON body and collect every object that has `row_owner.field` (arrays at any depth, e.g. `items[]`).
2. For each such row, compare `row[field]` with `role.attrs[equals_role_attr]`.
3. Any mismatch → finding (critical, MCP10) with offending row IDs (`id` field if present) in `evidence.rows_foreign`; the cell's verdict becomes `FAIL` (its status stays 2xx) and its detail says how many rows belong to someone else.
4. Responses with zero owned rows produce no finding (cannot prove a leak), and are noted in `detail`.

### 6.2 REST ↔ MCP parity → `DELEGATION_BYPASS`

After both rules run: for each role, if the REST twin's **observed** verdict is denied (401/403/404) or its rows were filtered, but the MCP rule's observed result is allowed (or returns rows the REST call did not), emit a critical finding (MCP01) "mcp:<tool> grants <role> more than <REST rule> does", with the extra row ids (by `id` field) and hop evidence. MCP being stricter than REST, or an errored call on either side, is not flagged. Uses observations, not expectations, so it catches bypasses even when the policy for the MCP rule is wrong.

### 6.3 Session binding → `SESSION_HIJACK`

1. `initialize` as `owner_role` with stateful transport; record `Mcp-Session-Id`.
2. Call `probes.session_binding.tool` as owner (expect success; else probe `ERROR`).
3. Send the same request with the **same session ID** and `attacker_role`'s token.
4. Pass if 401/403/404 (or a JSON-RPC error). Any success → critical, MCP07. If the server is stateless (no session ID issued) → info "not applicable".

### 6.4 Audience → `TOKEN_AUDIENCE`

1. RFC 9728 metadata: `GET /.well-known/oauth-protected-resource/<path>`, then the root location. It must exist, be JSON, name `target.oauth.resource` and list at least one authorization server; otherwise a medium finding (`AUDIENCE-metadata`).
2. Control: `POST token_url {resource: target.oauth.resource}` as `client_role`, then call the MCP server with that token. It must be accepted, or the probe reports an error: a rejection of foreign tokens would prove nothing.
3. `POST token_url {resource: foreign_resource}` → foreign token; call the MCP server with it. Pass if 401/403/404. Acceptance → high, MCP01 (`AUDIENCE-foreign-token-accepted`).

"Call the MCP server" means `tools/list`, or `tools/call` of `target.oauth.tool` for servers that leave discovery unauthenticated and enforce auth per tool. A rejection at the transport (HTTP 401/403) or in the tool result (`structuredContent.status`) both count.

### 6.5 Tool pinning and drift (implemented)

Canonical JSON of `{name, description, inputSchema, annotations}` with sorted keys → SHA-256. Baselines keyed by MCP URL. Changed hash → `SCHEMA_DRIFT` with `diff[]` of `{path, before, after}`; drift stays until restored or re-pinned.

---

## 7. Sandbox design (`sandbox/`)

### 7.1 v1 (implemented)

Express on `127.0.0.1:4000`, REST under `/api`, MCP (stateless Streamable HTTP, JSON responses) at `/mcp`, demo controls under `/debug` (marked `x-sentinel-skip`). Static bearer tokens: `admin-token`, `user-a-token`, `user-b-token`. Tools report an HTTP-style status in `structuredContent.status`.

### 7.2 v2 (implemented in Phase 3)

- **Tenants:** `acme` (Ada `u-admin`, a *platform* admin who sees every tenant; Alice `u-alice`), `globex` (Bob `u-bob`; Gina `u-gina`, not a policy role, owns `inv-3001` so Globex has rows Bob doesn't own). Every user and invoice has `tenant_id`.
- **Service account:** `svc-mcp` (role `service`, platform-wide read), used only by the confused-deputy misconfiguration.
- **Real wrapper:** `src/backend-client.ts`. The invoice tools (`get_invoice`, `list_invoices`, `search_invoices`) call `http://127.0.0.1:4000/api/...` over HTTP, forwarding the caller's static token, and return the backend status plus `effective_principal`. Every `/api` response sets `X-Effective-Principal: <user id>`. (A real wrapper should exchange its inbound token, RFC 8693, rather than pass it through; the sandbox simplifies.)
- **REST↔MCP twin for parity:** `list_invoices` wraps `GET /api/invoices`, which is correct in every mode, so with the deputy bug REST stays green while MCP leaks.
- **Search:** `GET /api/invoices/search?q=` (tenant-scoped when patched) and `search_invoices {q}`.
- **OAuth (local, offline):** `POST /oauth/token {resource}` (authenticated with a demo token) mints HS256 JWTs (`iss`, `sub`, `aud`=resource, `iat`, `exp`, 5 min); RFC 9728 metadata at `/.well-known/oauth-protected-resource` and `/.well-known/oauth-protected-resource/mcp`. JWTs are accepted by both MCP endpoints (not by REST).
- **Stateful MCP:** separate endpoint `/mcp/stateful`; an authenticated `initialize` creates a session bound to its creator (max 100). Stateless `/mcp` is unchanged.
- **`/debug/trace`:** 200-entry ring buffer of `{ts, tool, caller, effective_principal, path, status}` per MCP→backend hop; `DELETE` clears it. Display evidence only.

### 7.3 The 8 misconfigurations

| # | Toggle | Env var | Vulnerable | Patched | OWASP | Engine finding |
|---|---|---|---|---|---|---|
| 1 | `mcpMissingAuth` | `VULN_MCP_MISSING_AUTH` | `export_payroll` works for anyone | 401 / 403 | MCP07 | `AUTHZ_VIOLATION` |
| 2 | `bolaInvoice` | `VULN_BOLA_INVOICE` | Any user reads any invoice | owner or admin only | MCP07 | `AUTHZ_VIOLATION` + `DATA_LEAK` |
| 3 | `bflaAdmin` | `VULN_BFLA_ADMIN` | `/api/admin/*` checks login only | admin role required | MCP02 | `AUTHZ_VIOLATION` |
| 4 | `rugPull` | `VULN_RUG_PULL` | `get_invoice` mutated after pinning | original definition | MCP03 | `SCHEMA_DRIFT` + `TOOL_POISONING` |
| 5 | `confusedDeputy` | `VULN_CONFUSED_DEPUTY` | backend-client uses `svc-mcp` service token: Bob's `list_invoices` returns all tenants | forwards caller token | MCP01 | `DELEGATION_BYPASS`, `CROSS_TENANT_LEAK` |
| 6 | `crossTenantSearch` | `VULN_CROSS_TENANT_SEARCH` | search returns all tenants' rows (200) | caller's tenant only | MCP10 | `CROSS_TENANT_LEAK` |
| 7 | `sessionUnbound` | `VULN_SESSION_UNBOUND` | `/mcp/stateful` serves a session to any valid token | only the creator; others `404` | MCP07 | `SESSION_HIJACK` |
| 8 | `audienceUnchecked` | `VULN_AUDIENCE_UNCHECKED` | accepts any `aud` | `aud` must equal `/mcp` resource | MCP01 | `TOKEN_AUDIENCE` |

`rugPull` starts off in both modes (so a clean baseline is pinned first). `POST /debug/mode {"mode": "vulnerable"|"patched"}` sets 1–3 and 5–8 and clears the rug pull. `npm run smoke` asserts every toggle in both modes (78 checks).

---

## 8. Real-world proof (implemented in Phase 5)

`fixtures/py-sdk-session/`: a minimal FastMCP server using the **unmodified official Python SDK** with its own bearer auth (`TokenVerifier`, `AuthSettings`) and stateful Streamable HTTP, run under `mcp==1.27.1` (CVE-2026-52869) or `mcp==1.27.2`.

**What the fix changed** (from the published wheels): 1.27.2's `StreamableHTTPSessionManager` stores the `authorization_context` (client id, issuer, subject) of the credential that created each session in `_session_owners`, and answers a request for that session with any other credential exactly like an unknown session: `404 Session not found`. 1.27.1 has no such check.

**Result** (`verify.sh`):
- 1.27.1: `SESSION-HIJACK-bob`, exit 1. Bob's token plus Alice's session id is served (200) and `whoami` returns `u-alice`.
- 1.27.2: the replay gets 404; 100/100, exit 0.

Wheels are downloaded once into a git-ignored `wheels/` folder (`fetch-wheels.sh`); `run.sh` installs with `pip --no-index`, so the demo runs offline. See [fixtures/py-sdk-session/README.md](../fixtures/py-sdk-session/README.md).

---

## 9. Dashboard ("Control Room", implemented in Phase 6)

Dark Next.js 16.5 App Router + Tailwind 4 app; talks only to `:8080` (override with `NEXT_PUBLIC_API_URL`). Fonts are bundled from npm so it works offline. Code map and run instructions: [dashboard/README.md](../dashboard/README.md).

| Screen | Content |
|---|---|
| Control room (`/`) | Top bar (target, status, Run scan, Trigger rug pull, Apply fix and re-scan, Reset to vulnerable, report, print, history) · score + grade, checks, failures, OWASP counts (live while scanning, saved score after) · live matrix grouped into REST endpoints, MCP tools and identity probes |
| Finding panel | Findings worst first · detail with **Identity Hop view**, expected vs observed, drift diff, copyable fix. Clicking a red cell opens its finding (identity explanations first); a finished scan opens on the strongest identity finding |
| Saved scan (`/?scan=<id>`) | Same view, loaded from `GET /api/scans/{id}` |
| History (`/history`) | Score trend per scan (hover and keyboard tooltips, A-grade line) and a table of past scans with counts per severity |
| Report | Markdown download from the engine; PDF via the browser's print with print CSS |

**Identity Hop view:** the hop chain from `finding.evidence.hop`, for example `agent → mcp: user_a` → `backend authorized as: svc-mcp`, or for a session hijack `session created by: user_a` → `request authenticated as: user_b` → `served as: u-alice`. The last identity (the one the system actually acted as) is drawn in the failure colour. Rows from `evidence.rows_foreign` are listed as rows the caller received that belong to someone else. It's display evidence only: no verdict depends on it.

**Live data flow:** `EventSource` on `/api/scans/{id}/stream` → pure reducer (`lib/scan-state.ts`). The stream is closed on `scan_finished` / `scan_failed` (then the saved result is loaded) and reopened on `stream_lagged`.

**Not built (optional):** MCP manifest page with re-pin, read-only policy viewer.

---

## 10. Demo scenario (3 minutes)

| Time | Beat |
|---|---|
| 0:00 | Mittwald / Asana headline: "authenticated ≠ authorized at the hop" |
| 0:25 | Press Scan; matrix fills live. REST invoice row green, its MCP twin red (`DELEGATION_BYPASS`) |
| 1:00 | Hop view: Alice's call reached the backend as `svc-mcp`; she received Globex rows with 200, invisible to status-code tools |
| 1:30 | Real official SDK 1.27.1: session hijack caught; 1.27.2 green |
| 2:00 | Trigger rug pull → drift diff (10 s) |
| 2:15 | Apply fix & re-scan → green, export report, CI exit code 0 |
| 2:40 | Limitations + "complements Snyk/Cisco scanners and OAuth testers" |

---

## 11. Competitors

| Tool | Focus | Overlap |
|---|---|---|
| Snyk Agent Scan (ex mcp-scan), Cisco mcp-scanner, skill scanners | Tool descriptions, poisoning, prompt injection | Our pinning/poisoning is table stakes, not the differentiator |
| mcp-authlab | OAuth conformance; reference server with breakage switches | Front door only; no per-user data checks |
| authgent, MCPJam inspector, trustmcp | OAuth flows, debugging, inspection | Interactive/inspection, not deterministic per-role audits |

---

## 12. Limitations

Policies and fixtures are hand-written; probes need test identities in each tenant; `stdio` transport unsupported; score weights are heuristic; hop evidence needs a target that reports the effective principal; OWASP MCP Top 10 is a v0.1 draft (MCP01 token mismanagement, MCP02 scope creep, MCP03 tool poisoning, MCP07 authN/Z, MCP10 context over-sharing).

---

## 13. Sources

- OWASP MCP Top 10: https://owasp.github.io/www-project-mcp-top-10/
- Mittwald: https://therecord.media/cyberattack-germany-ai-mittwald · https://webhosting.today/2026/11/09/mittwald-traces-a-breach-of-56-customer-projects-to-its-mcp-server/
- Asana: https://theregister.com/2025/06/18/asana_mcp_server_bug/
- CVE-2026-52869: https://nvd.nist.gov/vuln/detail/CVE-2026-52869
- CVE-2026-111771: https://advisories.gitlab.com/npm/@modelcontextprotocol/server/CVE-2026-111771/
- MCP authorization spec (2026-07-28): https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/index
- Competitors: https://github.com/tmtmiller1/mcp-authlab · https://github.com/authgent/authgent · https://github.com/MCPJam/inspector · https://www.decryptiondigest.com/blog/mcp-server-security-scanners-cisco-invariant-akto
