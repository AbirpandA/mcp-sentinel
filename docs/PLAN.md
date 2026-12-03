# MCP Sentinel — Execution Plan

Phase-by-phase plan for v2: **"Does the user survive the hop?"** Each phase has a goal, test-first work items, the files involved and exit criteria. Update the checkboxes and the status table as work lands.

- **What and why:** [README](../README.md) · **Requirements:** [REQUIREMENTS.md](REQUIREMENTS.md) · **Design and contracts:** [SPEC.md](SPEC.md)

## Status

| Phase | Goal | Status |
|---|---|---|
| 0. Foundations | v1 sandbox + CLI engine | ✅ Done |
| 1. Docs and test baseline | README, requirements, spec, plan; tests for untested packages | ✅ Done |
| 2. Engine platform | Streaming, MCP safety gating, Markdown report, `audit serve` API + SSE | ✅ Done |
| 3. Sandbox v2 | Tenants, MCP → REST wrapper, 4 identity misconfigurations | ✅ Done |
| 4. Identity checks | Row ownership, REST ↔ MCP parity, session and audience probes | ✅ Done |
| 5. Real-world proof | CVE-2026-52869 on the unmodified official Python SDK | ✅ Done |
| 6. Dashboard | Control Room with live matrix and Identity Hop view | ✅ Done |
| 7. Demo and submission | Script, slides, dry runs, video | ✅ Done (live dry runs: presenter) |

**Dependencies:** 1 → (2 ∥ 3) → 4 → 6 → 7. Phase 5 can start any time after Phase 4's session probe.

---

## Working rules (every phase)

**Test-driven loop for each work item:**
1. Write a failing test.
2. Write the minimum code to pass it.
3. Refactor, then run the module commands.
4. Make **one atomic commit containing both test and code**. No red-only commits, no later "fix" commits, no co-author trailers.

| Module | Test style | Commands |
|---|---|---|
| Engine | Go table tests with `httptest` fakes (pattern: `engine/internal/matrix/runner_test.go`), golden files, temp SQLite | `cd engine && go test -count=1 -race ./... && go build ./...` |
| Sandbox | Vulnerable-vs-patched assertions in `scripts/smoke.mjs` | `cd sandbox && npm run build && npm run smoke` |
| Dashboard | Vitest for the pure logic in `lib/` (reducer, score, hop model, API client, selection) | `cd dashboard && npm test && npm run typecheck && npm run build` |

**Characterize before changing:** untested packages get tests that pin their current behaviour before they're edited.

**Invariants:** offline only · no LLM in verdicts · engine ↔ dashboard only via JSON REST + SSE · every finding has `id, severity, owasp_mcp_id, expected, observed, remediation_snippet`.

---

## Phase 0 — Foundations ✅

- [x] Sandbox: Express REST + MCP server on 127.0.0.1:4000, 4 toggles (`mcpMissingAuth`, `bolaInvoice`, `bflaAdmin`, `rugPull`), `/debug` controls, `openapi.yaml`, `roles.yaml`, smoke test.
- [x] Engine: `audit run` CLI; policy + OpenAPI loading; auto rules; SHA-256 pinning, drift diff; poisoning and hygiene; concurrent rate-limited role matrix with structural leak detection; score, OWASP summary, tables, JSON; SQLite; exit codes.
- **Exit met:** vulnerable scan 30/100 F (9 findings), rug pull 0/100 F, patched 100/100 A.

## Phase 1 — Docs and test baseline ✅

**Goal:** anyone can understand the problem, the product and the plan from the repo alone, and untested code gets a safety net before v2 changes it.

- [x] Root `README.md` (problem, product, how it works, real results, usage, status, limitations, team).
- [x] `docs/REQUIREMENTS.md` (requirement IDs with acceptance criteria, tech stack, file → logic map).
- [x] `docs/SPEC.md` rewritten for v2 (architecture, contracts, policy v2, check algorithms, sandbox design, demo).
- [x] `docs/PLAN.md` (this file).
- [x] Pointer notes in `sandbox/README.md` and `engine/README.md`; `Claude.md` repo map lists the new docs.
- [x] Characterization tests (no behaviour change), one commit each:
  - [x] `report`: `Print` table output and `SortFindings`.
  - [x] `remediate`: every snippet function returns non-empty, category-specific text.
  - [x] `planner`: `Build` explicit rules, auto rules, `x-sentinel-skip`, unsafe REST gating, coverage notes.
  - [x] `store`: `SaveScan` round trip, `Baselines` / `ReplaceBaselines`, `CountScans` on a temp DB.
- **Exit met:** coverage report 13% → 93.5%, remediate 0 → 100%, planner 0 → 98.5%, store 0 → 83.9%; all engine tests green with `-race`.

## Phase 2 — Engine platform

**Goal:** the engine runs as a local service that the dashboard and CI can drive. Independent of Phase 3.

- [x] **Characterize `internal/scan`** (0% today) with an `httptest` fake target before changing it: event order, persisted result, INCOMPLETE on errors.
- [x] **Per-rule streaming** (`internal/matrix/runner.go` `Run`). Test: a fast rule's cells are emitted before a slow rule's fake server responds.
- [x] **MCP unsafe gating** (`internal/planner`). Only tools annotated `readOnlyHint: true` are called unless the rule has `unsafe: true`; others get a `COVERAGE-unsafe-tool-*` info note. (After a rug pull, `get_invoice` declares `readOnlyHint: false` and is no longer called.)
- [x] **Markdown report** (`internal/report/markdown.go`). Golden-file test `testdata/report.golden.md`.
- [x] **Store additions** (`internal/store`): `ListScans`, `GetScan`. (No events table: finished scans' streams are rebuilt from the saved result.)
- [x] **`audit serve`** (`internal/api/`, `cmd/audit/main.go`): endpoints and SSE per [SPEC §5](SPEC.md#5-engine-api-contract-audit-serve-implemented-in-phase-2); allowlisted `/api/demo/*` proxy; CORS for `:3000` only; `409` while a scan runs; bind 127.0.0.1. `httptest` test for each endpoint.
- **Exit met:** against the real sandbox, 44 cells streamed over ~0.85 s, then findings and `scan_finished`; full demo through the API (30/100 F → rug pull 0/100 F → patch 100/100 A); foreign-origin POST 403, non-allowlisted demo path 404, non-loopback `--addr` refused. API coverage 86%.

## Phase 3 — Sandbox v2 ✅

**Goal:** the sandbox behaves like a real MCP wrapper over a multi-tenant API, so identity can actually be lost at the hop. Design: [SPEC §7](SPEC.md#7-sandbox-design-sandbox).

- [x] Tenants (`src/data.ts`): `acme` (Ada, Alice), `globex` (Bob); `tenant_id` on users and invoices.
- [x] `src/backend-client.ts`: MCP tools call `/api/*` over HTTP, forwarding the caller's token; backend sets `X-Effective-Principal`.
- [x] `confusedDeputy` toggle (service token instead of caller token), with new `list_invoices` tool as the REST↔MCP twin.
- [x] `GET /api/invoices/search` + `search_invoices` tool + `crossTenantSearch` toggle.
- [x] Stateful MCP at `/mcp/stateful` (stateless `/mcp` unchanged) + `sessionUnbound` toggle.
- [x] `src/oauth.ts`: local HS256 issuer, protected-resource metadata, `audienceUnchecked` toggle.
- [x] `/debug/trace` ring buffer (display only).
- [x] Each item lands with its smoke assertion; update `openapi.yaml` and `sandbox/README.md`.
- **Exit met:** `npm run smoke` green with 78 checks covering all 8 toggles in both modes; every by-hand command in `sandbox/README.md` verified in zsh. Engine demo: vulnerable 20/100 (MCP `get_invoice` now inherits BOLA), rug pull 0/100, patched 100/100. #5–#8 are not detected yet: they return normal 200s, which is what Phase 4 fixes.

## Phase 4 — Identity checks (the differentiator) ✅

**Goal:** the engine deterministically detects identity loss at the hop. Needs Phase 3 and Phase 2's streaming. Algorithms: [SPEC §6](SPEC.md#6-check-algorithms).

- [x] Policy schema (`internal/policy`): role `attrs`, `row_owner`, `parity_with`, `target.oauth`, `probes`. Validation tests first.
- [x] Row ownership → `CROSS_TENANT_LEAK` (`internal/matrix`).
- [x] REST ↔ MCP parity → `DELEGATION_BYPASS` (link validation at policy load + post-run pass comparing observations).
- [x] Session-binding probe → `SESSION_HIJACK` (`internal/probes/session.go`).
- [x] Audience + RFC 9728 probe → `TOKEN_AUDIENCE` (`internal/probes/audience.go`).
- [x] `finding.evidence` (foreign rows, hop identities); remediation snippets for the new categories; evidence in the Markdown report and `--details`; extend `sandbox/roles.yaml`.
- **Exit met:** vulnerable sandbox → 20 findings incl. `DELEGATION_BYPASS` ×2, `CROSS_TENANT_LEAK` ×6, `SESSION_HIJACK`, `TOKEN_AUDIENCE`, BOLA, BFLA, missing auth; drift after rug pull; REST list row green while its MCP twin is red; each misconfiguration detected in isolation from patched mode; patched → 100/100, exit 0. New package `internal/probes` (84% coverage).

## Phase 5 — Real-world proof ✅

**Goal:** show Sentinel catches a real CVE in unmodified official code.

- [x] `fixtures/py-sdk-session/`: ~40-line FastMCP server, the SDK's own bearer auth, stateful Streamable HTTP; per-version venvs for `mcp==1.27.1` and `mcp==1.27.2`; `fetch-wheels.sh` (one-time, git-ignored wheels) instead of committing ~15 MB of platform-specific binaries; `run.sh`; `verify.sh`; `policy.yaml`.
- **Exit met:** the spike worked first time. Confirmed from the published wheels that 1.27.2 adds per-session credential binding. `verify.sh`: 1.27.1 → SESSION-HIJACK-bob (bob's token + alice's session id served as `u-alice`), exit 1; 1.27.2 → replay 404, 100/100, exit 0. Installs use `pip --no-index` from local wheels.

## Phase 6 — Control Room dashboard ✅

**Goal:** the demo surface for running, watching, explaining and managing audits. Needs Phase 2 (and Phase 4 for the hop view). Design: [SPEC §9](SPEC.md#9-dashboard-control-room-implemented-in-phase-6).

- [x] Scaffold Next.js 16.5 App Router + TypeScript + Tailwind 4 (dark), Vitest; `lib/types.ts` mirrors `internal/model`. Fonts bundled from npm (no Google Fonts) to stay offline.
- [x] `lib/scan-state.ts` pure SSE event reducer (tests first) → live matrix + score header + OWASP chips.
- [x] Finding detail: expected vs observed, copy fix, drift diff viewer.
- [x] `lib/hop.ts` (tests first) → Identity Hop view, opened by default on the strongest identity finding.
- [x] Demo controls: Run scan, Trigger rug pull, Apply fix and re-scan, Reset to vulnerable.
- [x] History page with score trend.
- [x] Report export: Markdown download, PDF via print CSS.
- [ ] *(Optional)* Manifest page with re-pin; read-only policy viewer. Not built.
- **Out of scope:** in-UI policy editing, dashboard login, task tracking.
- **Exit met:** driven in a real browser against the sandbox and engine: first matrix cell ~150 ms after Run scan, 60 cells, 0/100 F with the Identity Hop view, clicking red cells opens the matching findings, Apply fix and re-scan → 100/100 with no red cells, no console errors; no horizontal scroll at 390 px; 38 Vitest tests, typecheck, build and `npm audit` clean (Next 16.5.0; 16.4.0 had critical advisories).

## Phase 7 — Demo and submission

- [x] 3-minute demo script with setup, timed beats, fallbacks and likely questions (kept locally as `docs/DEMO.md`, git-ignored).
- [x] One-command start and preflight: `scripts/demo.sh start | check | stop`. `check` dry-runs every beat (15 checks) and resets the sandbox and history.
- [x] Slides: problem → incidents → live demo → real CVE → limitations (11-slide deck on claude.ai, private until shared).
- [x] Backup video: `scripts/record-demo.mjs` records the real dashboard (captioned, ~50 s, 1600×900) to `.demo/backup-demo.webm`.
- [x] README screenshots from real runs; final polish.
- [ ] **For the presenter:** three live dry runs with Wi-Fi off, and a public link for the video in the README. These need a person.
- **Exit:** automated preflight passes (15/15); the human dry runs are the last step.

---

## If time runs short

**Cut in this order:** audience probe → PDF export → CVE fixture (keep the sandbox reproduction) → manifest page → rug-pull UI polish.

**Never cut:** REST ↔ MCP parity, cross-tenant check, Identity Hop view, live matrix.

## Final end-to-end verification

1. `cd engine && go test -race ./... && go build ./...`
2. `cd sandbox && npm run build && npm run smoke`
3. `cd dashboard && npm run typecheck && npm run build`
4. With Wi-Fi off:
   - vulnerable scan → expected findings;
   - patched → 100/100, exit 0;
   - CVE fixture red/green;
   - dashboard demo flow end to end.
