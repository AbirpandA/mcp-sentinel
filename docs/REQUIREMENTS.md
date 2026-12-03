# MCP Sentinel — Requirements

This document defines what the finished product must do, how well it must do it, what it is built with, and where each piece of logic lives. It is the reference for "is this feature done?".

- **Status legend:** ✅ Done · 🗓 Not built (optional or future work). Phase history is in [PLAN.md](PLAN.md).
- **Related:** [README](../README.md) (overview and usage) · [SPEC.md](SPEC.md) (architecture and contracts) · [PLAN.md](PLAN.md) (execution phases)

---

## 1. Purpose and scope

### 1.1 Product goal

MCP Sentinel verifies that **an end user's identity and permissions survive the hop from an AI agent, through an MCP server, to the backend API**. It does this by calling the target as each test role, through both REST and MCP, and comparing every response with a written policy. Verdicts are deterministic, the tool runs entirely offline, and results are usable in CI.

### 1.2 Target users

| User | Need |
|---|---|
| Developers building an MCP server on top of an existing API | Confidence that the MCP layer doesn't bypass the API's access control |
| Platform and security engineers | Repeatable evidence for reviews and audits, mapped to OWASP MCP Top 10 |
| CI pipelines | A pass/fail gate with stable finding IDs and exit codes |
| Hackathon judges (demo audience) | A clear, live demonstration of the problem and the fix |

### 1.3 In scope

- Streamable HTTP MCP servers and JSON REST APIs reachable from `localhost`.
- Bearer-token and anonymous identities; a local OAuth token issuer in the sandbox for audience testing.
- CLI, local HTTP API with SSE, and a local web dashboard.
- A deliberately vulnerable sandbox target and a real-SDK CVE fixture for demonstration.

### 1.4 Out of scope (this version)

- `stdio` MCP transport.
- Automatic policy inference ("guess what each role should see").
- Any cloud service, hosted version, telemetry or LLM-based judgement.
- Dashboard login, multi-user accounts, in-UI policy editing.
- Load or denial-of-service testing; running destructive actions against production.

---

## 2. Functional requirements

Each requirement has an ID, a description, acceptance criteria and a status. IDs are stable; new ones are appended.

### 2.1 FR-POL — Policy and targets

| ID | Requirement | Acceptance criteria | Status |
|---|---|---|---|
| FR-POL-1 | Load a YAML policy (`roles.yaml`) with `target`, `roles`, `rules` and `mcp` sections | Valid file loads; unknown role in `expect`, missing params or bad severity fail with a clear error naming the rule | ✅ |
| FR-POL-2 | Roles support `bearer` (inline `token` or `token_env`), custom `header` and `none` auth; role order defines matrix column order | Headers built per role; columns appear in file order | ✅ |
| FR-POL-3 | Rules target `rest` (method + path + params) or `mcp_tool` (name + arguments) and give `allow`/`deny` per role | Both kinds execute; path params substituted from `params` | ✅ |
| FR-POL-4 | Rules may declare `forbidden_fields`, `forbidden_fields_all_roles`, `severity`, `owasp_mcp_id`, `remediation_hint`, `unsafe` | Each field changes evaluation/output as documented | ✅ |
| FR-POL-5 | Read an OpenAPI 3.x spec; generate `auto-*` rules for GET operations with `x-required-role` and examples; honour `x-sentinel-skip` | Auto rules appear in the matrix; skipped routes never called | ✅ |
| FR-POL-6 | Roles may carry `attrs` (e.g. `tenant`, `user_id`) | Attrs available to row-ownership checks; validated as strings | ✅ |
| FR-POL-7 | Rules may declare `row_owner: {field, equals_role_attr, exempt_roles}` | Rejects allowed, non-exempt roles lacking the attr and unknown exempt roles; used by FR-MAT-5 | ✅ |
| FR-POL-8 | MCP rules may declare `parity_with: <rest-rule-id>` | Policy load rejects links to missing or non-REST rules, and parity_with on non-MCP rules | ✅ |
| FR-POL-9 | `target.oauth {token_url, resource, foreign_resource, client_role, tool}` configures the audience probe; `probes.session_binding {mcp_url, owner_role, attacker_role, tool}` the session probe | Missing block = probe not run; incomplete blocks and anonymous/identical probe roles rejected | ✅ |

### 2.2 FR-INT — MCP integrity

| ID | Requirement | Acceptance criteria | Status |
|---|---|---|---|
| FR-INT-1 | List tools via `tools/list` as `mcp.pin_with_role` | Tool list retrieved over JSON or SSE responses | ✅ |
| FR-INT-2 | Pin a SHA-256 of each tool's canonical `{name, description, inputSchema, annotations}` in SQLite, scoped by MCP URL | First scan stores baselines (`PINNED`); identical tools report `MATCH` | ✅ |
| FR-INT-3 | Detect drift with a field-level diff | Changed tool → `SCHEMA_DRIFT` finding with `diff[]` (`path`, `before`, `after`); stays `DRIFT` until restored or `--repin` | ✅ |
| FR-INT-4 | Report new and removed tools | `NEW` / `REMOVED` statuses with findings | ✅ |
| FR-INT-5 | Detect tool poisoning: instruction-like patterns in descriptions | Configurable regexes; match → `TOOL_POISONING` | ✅ |
| FR-INT-6 | Hygiene: state-changing tools must set `destructiveHint` | Missing hint → `HYGIENE` finding | ✅ |
| FR-INT-7 | Only call MCP tools that declare `readOnlyHint: true` unless the rule has `unsafe: true` (MCP defaults treat unannotated tools as destructive) | Such rules are skipped with a `COVERAGE-unsafe-tool-*` info note and never called | ✅ |
| FR-INT-8 | Re-pin current manifest on request | `--repin` (CLI) and `POST /api/scans {"repin":true}` (API) replace baselines | ✅ (no dashboard button) |

### 2.3 FR-MAT — Role permission matrix

| ID | Requirement | Acceptance criteria | Status |
|---|---|---|---|
| FR-MAT-1 | Run every rule as every role through a bounded, rate-limited worker pool | `--concurrency` and `--rps` respected; one MCP session per role; explicit per-request timeout | ✅ |
| FR-MAT-2 | Deterministic verdicts: `allow` = 2xx, `deny` = 401/403/404, MCP status from `structuredContent.status` | Any other status or transport error = `ERROR`, never `PASS` | ✅ |
| FR-MAT-3 | Structural leak detection | Forbidden fields in any response (including 403 bodies) → `DATA_LEAK`; key overlap with an allowed role's response reported in `observed` | ✅ |
| FR-MAT-4 | Stream results per rule as soon as that rule's jobs finish | Test: fast rule's cells emitted before slow rule's server responds | ✅ |
| FR-MAT-5 | Row-level ownership | Any returned row whose `row_owner.field` ≠ the caller's attr → `CROSS_TENANT_LEAK`, even on 200; evidence lists offending row IDs | ✅ |
| FR-MAT-6 | REST ↔ MCP parity | MCP rule allows a role its `parity_with` REST rule denies, or returns row ids REST didn't (by observation) → `DELEGATION_BYPASS` | ✅ |
| FR-MAT-7 | Never follow redirects | 3xx is recorded, not followed | ✅ |

### 2.4 FR-PRB — Identity probes

| ID | Requirement | Acceptance criteria | Status |
|---|---|---|---|
| FR-PRB-1 | Session-binding probe | Open a stateful MCP session as role A, replay `Mcp-Session-Id` with role B's token; expect 401/403/404; acceptance → `SESSION_HIJACK` (MCP07); stateless server → info note | ✅ |
| FR-PRB-2 | Token audience probe | Control call with an own-audience token must succeed; then a `foreign_resource` token; acceptance → `TOKEN_AUDIENCE` (MCP01) | ✅ |
| FR-PRB-3 | Protected-resource metadata check (RFC 9728) | `/.well-known/oauth-protected-resource` exists and names the resource and lists `authorization_servers` (path-specific or root location); otherwise a medium finding | ✅ |
| FR-PRB-4 | Real-SDK proof | Session probe fails against the unmodified official Python SDK `mcp==1.27.1` (SESSION-HIJACK, exit 1) and passes on `1.27.2` (replay 404, exit 0); `fixtures/py-sdk-session/verify.sh` asserts both, offline after a one-time wheel fetch | ✅ |

### 2.5 FR-RPT — Findings, scoring and reports

| ID | Requirement | Acceptance criteria | Status |
|---|---|---|---|
| FR-RPT-1 | Every finding contains `id`, `severity`, `owasp_mcp_id`, `expected`, `observed`, `remediation_snippet` (plus `category`, `title`, `resource`, optional `role`, `rule_id`, `diff`) | Enforced in code and tests; no empty required field | ✅ |
| FR-RPT-2 | Stable finding IDs across scans | e.g. `AUTHZ-<rule>-<role>`, `DRIFT-<tool>` | ✅ |
| FR-RPT-3 | Score 0–100: each affected rule/tool deducts once at worst severity (critical 20, high 10, medium 5, low 2); grades A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 50, F | Unit tested | ✅ |
| FR-RPT-4 | Errored checks make the grade `INCOMPLETE` and hide the score | Dead target never shows green | ✅ |
| FR-RPT-5 | Exit codes: `0` clean, `1` findings ≥ `--fail-on`, `2` incomplete | Verified by running against vulnerable, patched and stopped sandbox | ✅ |
| FR-RPT-6 | Output formats: terminal tables, `--details`, `--json` | Each prints correctly | ✅ |
| FR-RPT-7 | Markdown report | Golden-file test; includes score, matrix, findings with evidence and fixes; HTML-escaped so poisoning payloads stay visible on GitHub | ✅ |
| FR-RPT-8 | PDF report | Browser print of the dashboard with print CSS (light, no controls) | ✅ |
| FR-RPT-9 | Remediation snippet for each category | Copyable code or config; identity categories included | ✅ |
| FR-RPT-10 | Persist scans, findings, cells and baselines in SQLite | Scan history queryable after restart | ✅ |

### 2.6 FR-API — Local engine API (`audit serve`, port 8080)

| ID | Endpoint | Acceptance criteria | Status |
|---|---|---|---|
| FR-API-1 | `POST /api/scans` | Starts a scan, returns `202 {id}` immediately; `409` if one is already running; optional `{"repin":true}` | ✅ |
| FR-API-2 | `GET /api/scans` | Running scan first, then past scans (id, status, time, score, grade, counts), newest first | ✅ |
| FR-API-3 | `GET /api/scans/:id` | Full `ScanResult` JSON; `409` while running; `404` for unknown id | ✅ |
| FR-API-4 | `GET /api/scans/:id/stream` | SSE: backlog then live `scan_started`, `tools_listed`, `cell`, `finding`, `scan_finished` (or `scan_failed`); finished scans rebuilt from the store; heartbeats | ✅ |
| FR-API-5 | `GET /api/scans/:id/report.md` | Markdown report download (`text/markdown`, attachment) | ✅ |
| FR-API-6 | `GET /api/tools` | Manifest with hashes and status from the latest scan; re-pin via `POST /api/scans {"repin":true}` | ✅ |
| FR-API-7 | `POST /api/demo/{rug-pull,restore,patch,vulnerable}`, `GET /api/demo/state` | Allowlisted proxy to sandbox `/debug`, only with `--sandbox-url`; any other path → `404` | ✅ |
| FR-API-8 | Loopback-only `--addr`; CORS allows only the dashboard origin; foreign-origin `POST` → `403` | Tested | ✅ |

### 2.7 FR-UI — Dashboard ("Control Room", port 3000)

| ID | Requirement | Acceptance criteria | Status |
|---|---|---|---|
| FR-UI-1 | Scan page: Scan button, live permission matrix (red/green/amber) via `EventSource`, score header with OWASP chips | Cells appear as SSE events arrive (first cell ~150 ms after Run scan in the browser test) | ✅ |
| FR-UI-2 | Finding detail: expected vs observed side by side, copyable fix, drift diff viewer | Copy button copies the exact snippet | ✅ |
| FR-UI-3 | Identity Hop view: identity at each hop (caller → identity the backend acted as), rows that belong to someone else | Built from `finding.evidence` only (display, never a verdict); opens by default on the strongest identity finding | ✅ |
| FR-UI-4 | Demo controls: Run scan, Trigger rug pull, Apply fix and re-scan, Reset to vulnerable | Calls FR-API-7 then starts a scan; clear message when demo controls are off | ✅ |
| FR-UI-5 | Scan history with score trend; click to reopen a scan | Uses FR-API-2/3; `/?scan=<id>` opens a saved scan | ✅ |
| FR-UI-6 | Report export (Markdown download, PDF via print) | Files open correctly | ✅ |
| FR-UI-7 | *(Nice to have)* MCP manifest page and read-only policy viewer | — | 🗓 optional (not built) |

### 2.8 FR-SBX — Demo sandbox (port 4000)

| ID | Misconfiguration (toggle) | OWASP MCP | Vulnerable behaviour | Status |
|---|---|---|---|---|
| FR-SBX-1 | `mcpMissingAuth` | MCP07 | `export_payroll` tool returns payroll to anyone | ✅ |
| FR-SBX-2 | `bolaInvoice` | MCP07 | `GET /api/invoices/:id` returns other users' invoices | ✅ |
| FR-SBX-3 | `bflaAdmin` | MCP02 | `/api/admin/*` only checks login, not role | ✅ |
| FR-SBX-4 | `rugPull` | MCP03 | `get_invoice` description/schema mutated after pinning | ✅ |
| FR-SBX-5 | `confusedDeputy` | MCP01 / MCP07 | MCP invoice tools call the backend with the `svc-mcp` service token instead of the caller's | ✅ |
| FR-SBX-6 | `crossTenantSearch` | MCP10 | `GET /api/invoices/search` and `search_invoices` return rows from all tenants with 200 | ✅ |
| FR-SBX-7 | `sessionUnbound` | MCP07 | `/mcp/stateful` sessions accept any valid token, not just their creator | ✅ |
| FR-SBX-8 | `audienceUnchecked` | MCP01 | MCP accepts JWTs minted for another resource | ✅ |

Common sandbox requirements:
- Every toggle switchable at boot (env var) and at runtime (`/debug`), with vulnerable and patched modes. ✅
- Invoice MCP tools call the REST API over HTTP like a real wrapper; tenants `acme` (Ada platform admin, Alice) and `globex` (Bob, Gina). ✅
- Demo-only evidence: `X-Effective-Principal` response header, `effective_principal` in tool results and the `/debug/trace` ring buffer. The engine must not depend on these for verdicts. ✅
- `npm run smoke` asserts each toggle in both modes (78 checks). ✅

---

## 3. Non-functional requirements

| ID | Requirement | Measure |
|---|---|---|
| NFR-1 Offline | No network access beyond the configured targets; no cloud, telemetry or remote fonts | Full demo passes with Wi-Fi off |
| NFR-2 Deterministic | No LLM or randomness in verdicts | Same target state → identical findings and score |
| NFR-3 Local only | Engine API and sandbox bind `127.0.0.1` | Not reachable from another machine |
| NFR-4 Never falsely green | Errors produce `ERROR` cells and `INCOMPLETE` grade | Stopped target → exit `2` |
| NFR-5 Safe by default | Unsafe REST methods and MCP tools not declared read-only run only with `unsafe: true`; no redirects followed | Unit tests |
| NFR-6 Bounded load | Concurrency and rate limit configurable (defaults 8 / 50 rps); per-request timeout (default 5 s) | Flags honoured |
| NFR-7 Performance | Full sandbox scan completes in < 10 s; first matrix cell on dashboard < 1 s after Scan | Current CLI: ~1 s |
| NFR-8 Decoupled | Engine and dashboard communicate only via JSON REST + SSE | No shared code imports |
| NFR-9 Portable | Pure-Go SQLite (no CGO); single static `audit` binary | `go build` on macOS/Linux |
| NFR-10 Testable | Every slice built test-first; CLAUDE.md commands green before commit | CI-equivalent local run |

---

## 4. Tech stack

| Layer | Technology | Why |
|---|---|---|
| Engine language | **Go 1.26** | Fast concurrent HTTP, single binary, strong standard library |
| CLI | `spf13/cobra` | Standard Go CLI framework with flags and subcommands |
| HTTP / logging | `net/http`, `log/slog` (stdlib) | No framework needed; structured logs |
| Storage | **SQLite** via `modernc.org/sqlite` | Embedded, offline, no CGO |
| Config parsing | `gopkg.in/yaml.v3` | Policy and OpenAPI YAML |
| Concurrency | Bounded worker pool + token-bucket rate limiter, `context` timeouts | Safe, predictable load on targets |
| Sandbox | **Node.js 20+, TypeScript, Express**, `@modelcontextprotocol/sdk`, `zod` | Uses the official MCP SDK, like real MCP servers do |
| Dashboard | **Next.js 16.5 (App Router), TypeScript, Tailwind CSS 4**, native `EventSource`, IBM Plex bundled via `@fontsource` | Fast to build, good demo visuals, live updates over SSE, fonts work offline |
| Dashboard tests | **Vitest** (Node environment) | Fast unit tests for the pure logic in `lib/` |
| CVE fixture | **Python + official `mcp` SDK** (1.27.1 and 1.27.2, vendored wheels) | Proves results on unmodified real code |
| Engine tests | Go `testing` + `net/http/httptest` fakes, golden files | No live dependencies in unit tests |

---

## 5. Architecture, data models and API contract

### 5.1 Data flow

```
roles.yaml + openapi.yaml
        │
        ▼
   policy.Load / openapi.Load ──▶ planner.Build ──▶ checks
                                                      │
          mcp.Session.ListTools ──▶ inspector.Inspect (pin, drift, poisoning, hygiene)
                                                      │
                                   matrix.Runner.Run (worker pool) ──▶ matrix.Evaluate
                                                      │
                                   report.Score / OwaspSummary
                                                      │
                     store.SaveScan (SQLite) ◀────────┤──────▶ report.Print (CLI)
                                                      │
                                 model.Event stream ──▶ internal/api SSE ──▶ dashboard
```

### 5.2 Data models (engine `internal/model`, JSON is the API contract)

| Type | Key fields |
|---|---|
| `Finding` | `id`, `severity` (critical/high/medium/low/info), `owasp_mcp_id`, `category`, `title`, `resource`, `role?`, `rule_id?`, `expected`, `observed`, `remediation_snippet`, `diff?[]` |
| `Change` | `path`, `before`, `after` (one field-level drift difference) |
| `Cell` | `rule_id`, `resource`, `role`, `expected` (allow/deny), `status`, `verdict` (PASS/FAIL/ERROR), `detail?` |
| `ToolReport` | `name`, `sha256`, `pinned_sha256?`, `status` (PINNED/MATCH/DRIFT/NEW/REMOVED) |
| `ScanResult` | `id`, `started_at`, `finished_at`, `target`, `score`, `grade`, `roles[]`, `tools[]`, `cells[]`, `findings[]`, `owasp_summary`, `errors?[]` |
| `Event` | `type` (scan_started/tools_listed/cell/finding/scan_finished), `scan_id`, `cell?`, `finding?`, `message?` |

**Finding categories:** existing `AUTHZ_VIOLATION`, `DATA_LEAK`, `POLICY_MISMATCH`, `SCHEMA_DRIFT`, `TOOL_POISONING`, `HYGIENE`, `COVERAGE`; planned `CROSS_TENANT_LEAK`, `DELEGATION_BYPASS`, `SESSION_HIJACK`, `TOKEN_AUDIENCE` (see §7).

**SQLite tables:** `scans`, `findings`, `matrix_cells`, `tool_baselines` (keyed by target MCP URL + tool name).

### 5.3 API contract

See §2.6. SSE frames are `event: <type>` + `data: <Event JSON>`. Full request/response examples live in [SPEC.md](SPEC.md).

---

## 6. Repository structure and file → logic map

```
mcp-sentinel/
├── README.md                     Product overview, problem, usage, status
├── CLAUDE.md                     Rules for AI-assisted development (commands, invariants, commit rules)
├── .claude/rules/                Per-area coding rules (go-engine.md, nextjs-ui.md)
├── docs/
│   ├── REQUIREMENTS.md           This file
│   ├── SPEC.md                   Architecture, data models, API contract, demo scenarios
│   └── PLAN.md                   Phase plan and status
├── engine/
├── sandbox/
├── dashboard/                    Control Room (Next.js)
├── fixtures/py-sdk-session/      official-SDK CVE fixture
├── contract/                     engine ↔ dashboard JSON fixtures (generated by engine tests, read by dashboard tests)
├── scripts/                      demo.sh, record-demo.mjs
└── LICENSE                       Apache-2.0
```

### 6.1 Engine (`engine/`)

| Path | Logic it holds | Status |
|---|---|---|
| `cmd/audit/main.go` | Cobra CLI: `audit run` (flags, output, exit codes) and `audit serve` (loopback check, graceful shutdown) | ✅ |
| `internal/policy/policy.go` | `roles.yaml` types and loader (`Load`), rule validation (`ValidateRule`), role headers, path params, `IsSafeMethod` | ✅ |
| `internal/openapi/openapi.go` | Minimal OpenAPI 3.x reader: operations, `x-required-role`, `x-sentinel-skip`, path examples | ✅ |
| `internal/mcp/client.go` | Streamable HTTP JSON-RPC client: `Connect`, `ListTools`, `CallTool`, JSON and SSE responses, typed errors | ✅ |
| `internal/pin/pin.go` | Canonical JSON of a tool (`Canonical`), SHA-256 (`Hash`), field-level structural diff (`Diff`) | ✅ |
| `internal/planner/planner.go` | `Build`: explicit rules + auto rules from OpenAPI + coverage notes; unsafe gating for REST methods and non-read-only MCP tools (parity links are validated at policy load) | ✅ |
| `internal/matrix/runner.go` | Worker pool + rate limiter (`Runner.Run`) streaming each rule's row as it finishes, REST and MCP execution, one session per role, deterministic `Evaluate`, `KeySet` structural comparison, row ownership (`rowOwnership`), REST↔MCP `Parity`, `FromCallResult` | ✅ |
| `internal/inspector/inspector.go` | `Inspect`: baseline pinning, drift, new/removed tools; `Hygiene`: poisoning patterns and `destructiveHint` | ✅ |
| `internal/remediate/remediate.go` | Fix snippets per finding type (`Authz`, `LeakAllowed`, `LeakDenied`, `Mismatch`, `Drift`, `Poisoning`, `DestructiveHint`, `Coverage`, …) | ✅ |
| `internal/report/score.go` | `Score` (0–100 + grade), `OwaspSummary` | ✅ |
| `internal/report/table.go` | Terminal output: manifest, matrix, findings tables (`Print`, `SortFindings`) | ✅ |
| `internal/report/markdown.go` | Markdown report generator (`Markdown`), table/HTML escaping, safe code fences | ✅ |
| `internal/scan/scan.go` | `Run`: orchestrates load → list tools → plan → inspect + matrix → score → persist; emits `model.Event` via `OnEvent` | ✅ |
| `internal/store/store.go` | SQLite schema and access: `Open`, `SaveScan`, `GetScan`, `ListScans`, `Baselines`, `ReplaceBaselines`, `CountScans` | ✅ |
| `internal/model/model.go` | Shared types and JSON contract (see §5.2) | ✅ |
| `internal/api/api.go` | `audit serve` handlers, SSE hub (backlog + live fan-out), replay of saved scans, one-scan lock, demo allowlist proxy, CORS/origin guard | ✅ |
| `internal/probes/session.go` | Session-binding probe (`SessionBinding`), probe `Result` type | ✅ |
| `internal/probes/audience.go` | Token audience and RFC 9728 metadata probe (`Audience`) | ✅ |
| `internal/*/*_test.go` | Unit tests (httptest fakes, table tests, golden files) | ✅ partial |

### 6.2 Sandbox (`sandbox/`)

| Path | Logic it holds | Status |
|---|---|---|
| `src/index.ts` | Express app on 127.0.0.1:4000, `/mcp` Streamable HTTP wiring, startup banner | ✅ |
| `src/config.ts` | 8 toggles, `TOGGLE_META` (env var, OWASP ID, summary), mode parsing | ✅ |
| `src/data.ts` | Fixed fixtures: tenants, users (incl. `svc-mcp`), invoices, employees; `isPlatformWide` | ✅ |
| `src/auth.ts` | Bearer token → identity, auth middleware | ✅ |
| `src/rest.ts` | REST routes: me, invoices, search, employees, admin (misconfigs 2, 3, 6) | ✅ |
| `src/mcp.ts` | MCP tools: `whoami`, `get_invoice`, `list_invoices`, `search_invoices` (invoice tools wrap REST), `list_employees`, `export_payroll`, `delete_employee` (misconfigs 1, 4) | ✅ |
| `src/debug.ts` | `/debug/state`, `/debug/mode`, `/debug/toggles`, `/debug/rug-pull`, `/debug/trace` | ✅ |
| `src/backend-client.ts` | MCP → REST HTTP client (forwards caller token, or the service token when `confusedDeputy`); records hops | ✅ |
| `src/sessions.ts` | Stateful `/mcp/stateful` endpoint, session store, principal binding (`sessionUnbound`) | ✅ |
| `src/trace.ts` | Hop ring buffer behind `/debug/trace` | ✅ |
| `src/oauth.ts` | Local HS256 token issuer, RFC 9728 metadata, JWT verification for MCP (`audienceUnchecked`) | ✅ |
| `openapi.yaml` | REST surface with `x-required-role`, `x-sentinel-skip` on `/debug` | ✅ |
| `roles.yaml` | Demo test policy (roles with attrs, rules incl. row_owner/parity_with, oauth and session probes, MCP pinning/hygiene) | ✅ |
| `scripts/smoke.mjs` | Boots on :4999, asserts all 8 toggles in vulnerable and patched modes (78 checks) | ✅ |

### 6.3 Dashboard (`dashboard/`)

| Path | Logic it holds | Status |
|---|---|---|
| `app/page.tsx` | Control room page (`?scan=<id>` opens a saved scan) | ✅ |
| `app/history/page.tsx` | Scan history table and score trend | ✅ |
| `app/layout.tsx`, `app/globals.css` | Bundled IBM Plex fonts, colour/type tokens, print styles | ✅ |
| `components/ControlRoom.tsx` | Page composition, demo actions, finding selection | ✅ |
| `components/Matrix.tsx` | Grouped rules × roles matrix, cell buttons | ✅ |
| `components/HopView.tsx` | Identity Hop view | ✅ |
| `components/FindingDetail.tsx`, `FindingsList.tsx`, `CopyButton.tsx` | Finding list and detail: expected/observed, drift diff, fix | ✅ |
| `components/TopBar.tsx`, `ScoreSummary.tsx`, `ScoreTrend.tsx` | Controls and status, score, history chart | ✅ |
| `lib/types.ts` | TypeScript mirror of `internal/model` JSON | ✅ |
| `lib/api.ts` | Typed client for the `:8080` API (409 attaches to the running scan) | ✅ |
| `lib/scan-state.ts` | Pure reducer: SSE events → matrix state; row grouping | ✅ |
| `lib/use-scan.ts` | `EventSource` wiring (close on end, reconnect on lag) | ✅ |
| `lib/score.ts` | Port of the engine's score/grade | ✅ |
| `lib/hop.ts`, `lib/select.ts`, `lib/trend.ts`, `lib/format.ts` | Hop model, cell → finding and default selection, trend points, sorting/labels | ✅ |
| `lib/*.test.ts` | Vitest unit tests (43), including `contract.test.ts` against `contract/*.json` | ✅ |

### 6.4 CVE fixture (`fixtures/py-sdk-session/`)

| Path | Logic it holds | Status |
|---|---|---|
| `server.py` | ~40-line FastMCP server on the unmodified SDK: its own bearer auth, stateful Streamable HTTP, `whoami` reporting the session's identity | ✅ |
| `requirements-vuln.txt` / `requirements-fixed.txt` | `mcp==1.27.1` / `mcp==1.27.2` | ✅ |
| `fetch-wheels.sh` | One-time download of both versions + deps into `wheels/` (git-ignored, platform-specific) | ✅ |
| `run.sh` | Per-version venv, `pip --no-index` install, start the server | ✅ |
| `verify.sh` | The test: red on 1.27.1, green on 1.27.2 | ✅ |
| `policy.yaml` | Two roles and the session-binding probe | ✅ |

---|---|
| `server.py` | ~40-line FastMCP server with bearer auth, stateful Streamable HTTP |
| `requirements-vuln.txt` / `requirements-fixed.txt` | `mcp==1.27.1` / `mcp==1.27.2` |
| `wheels/` | Vendored wheels for offline install |
| `run.sh` | Creates venvs, starts the chosen version |
| `policy.yaml` | Minimal policy for the session probe |

---

## 7. Finding categories

| Category | Trigger | Default severity | OWASP MCP | Remediation direction | Status |
|---|---|---|---|---|---|
| `AUTHZ_VIOLATION` | Role allowed where policy says deny | Rule severity | Rule's ID | Add ownership/role check | ✅ |
| `POLICY_MISMATCH` | Role denied where policy says allow | Low | Rule's ID | Fix over-restrictive check or policy | ✅ |
| `DATA_LEAK` | Forbidden fields in a response | Rule severity | Rule's ID | Strip fields / serializer allowlist | ✅ |
| `SCHEMA_DRIFT` | Tool hash differs from pinned baseline (new tool: medium; removed: low) | `mcp.drift.severity` (critical) | MCP03 | Review change, restore or re-pin | ✅ |
| `TOOL_POISONING` | Instruction-like text in a description | High | MCP03 | Remove hidden instructions | ✅ |
| `HYGIENE` | State-changing tool without `destructiveHint`, or undeclared behaviour | Medium | MCP02 / MCP03 | Add annotations | ✅ |
| `COVERAGE` | Operation/tool not covered by any rule | Info | — | Add a rule | ✅ |
| `CROSS_TENANT_LEAK` | Returned row owned by another tenant/user | Critical | MCP10 | Filter by caller's tenant in the query | ✅ |
| `DELEGATION_BYPASS` | MCP tool allows a role, or returns rows, its REST twin doesn't | Critical | MCP01 | Act as the caller (token exchange), not a service account | ✅ |
| `SESSION_HIJACK` | Session replay with another user's token accepted | Critical | MCP07 | Bind sessions to the authenticated principal | ✅ |
| `TOKEN_AUDIENCE` | Foreign-audience token accepted / no PRM metadata | High / Medium | MCP01 | Validate `aud` against this resource; publish RFC 9728 metadata | ✅ |

---

## 8. Testing strategy and Definition of Done

### 8.1 Test-driven workflow

1. Write a failing test for the slice.
2. Write the minimum code to pass it.
3. Refactor, then run the module commands below.
4. Commit test and code together as one atomic commit (no red-only commits, no later "fix" commits).

Untested packages get **characterization tests** that pin current behaviour before they are changed.

| Module | Test style | Commands |
|---|---|---|
| Engine | Go table tests, `httptest` fake servers, golden files, temp SQLite DBs | `cd engine && go test -race ./... && go build ./...` |
| Sandbox | Smoke assertions per toggle, vulnerable vs patched | `cd sandbox && npm run build && npm run smoke` |
| Dashboard | Vitest + Testing Library for reducers and model builders | `cd dashboard && npm run typecheck && npm run build` |
| End to end | Vulnerable → expected findings; patched → 100/100, exit 0; offline | Manual script in PLAN.md |

### 8.2 Definition of Done (per feature)

- Requirement's acceptance criteria met and covered by a test.
- Module commands green.
- Every new finding type has all required fields and a remediation snippet.
- Docs updated (status in this file, README feature table, PLAN.md).
- One atomic commit; PR (when used) includes a localhost screenshot or failing-test evidence.
