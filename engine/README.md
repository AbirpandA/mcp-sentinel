# MCP Sentinel Engine

> Part of [MCP Sentinel](../README.md). Requirements: [docs/REQUIREMENTS.md](../docs/REQUIREMENTS.md) · Design: [docs/SPEC.md](../docs/SPEC.md) · Plan: [docs/PLAN.md](../docs/PLAN.md)

Go CLI that audits a REST API and an MCP server against a role policy:

- **MCP integrity**: lists tools with `tools/list`, pins a SHA-256 of each tool's canonical `{name, description, inputSchema, annotations}` in SQLite, and reports `SCHEMA_DRIFT` with a field-level diff when a definition changes (rug pull). It also flags instruction-like text in descriptions (tool poisoning) and state-changing tools that have no `destructiveHint`.
- **Role matrix**: runs every policy rule as every role through a bounded, rate-limited worker pool. Verdicts are plain code, with no LLM: `allow` means 2xx and `deny` means 401/403/404. Any other status, or a transport error, makes the cell `ERROR`, never a pass.
- **Structural comparison**: catches partial leaks that status codes miss. It reports forbidden fields in a response (even inside a 403 body) and how many JSON keys a denied role's response shares with an allowed role's response.

Pure Go: `cobra`, `log/slog`, `net/http`, `modernc.org/sqlite` (no CGO), `yaml.v3`. Runs fully offline.

## Usage

```bash
cd engine
go build -o bin/audit ./cmd/audit

# Uses target.base_url / target.mcp_url / target.openapi from the policy
./bin/audit run --policy ../sandbox/roles.yaml

# SPEC-style invocation; a bare --mcp origin gets /mcp appended
./bin/audit run --openapi ../sandbox/openapi.yaml --mcp http://localhost:4000 --policy ../sandbox/roles.yaml

./bin/audit run --policy ../sandbox/roles.yaml --details   # expected / observed / remediation per finding
./bin/audit run --policy ../sandbox/roles.yaml --json      # full ScanResult for tooling
./bin/audit run --policy ../sandbox/roles.yaml --repin     # accept the current MCP manifest as the baseline
```

| Flag | Default | |
| --- | --- | --- |
| `--db` | `sentinel.db` | SQLite file (scans, findings, matrix cells, tool baselines) |
| `--concurrency` | `8` | max in-flight checks |
| `--rps` | `50` | max checks started per second (`0` = unlimited) |
| `--timeout` | `5s` | per-request deadline |
| `--fail-on` | `high` | exit 1 if any finding is at or above this severity (`none` to disable) |
| `--no-mcp` | | REST only |
| `--show-info` | | list informational coverage notes |

**Exit codes**: `0` clean · `1` findings at or above `--fail-on` · `2` the scan could not complete (unreachable target or errored checks). If any check errors, the grade is `INCOMPLETE` and no score is shown, so a dead target never looks green.

## Demo against the sandbox

```bash
(cd ../sandbox && npm start) &
./bin/audit run --policy ../sandbox/roles.yaml                # pins manifest; BOLA (REST + MCP)/BFLA/missing-auth fail -> 20/100 F
curl -XPOST localhost:4000/debug/rug-pull
./bin/audit run --policy ../sandbox/roles.yaml -d             # + SCHEMA_DRIFT and POISON on get_invoice -> 0/100 F
curl -XPOST localhost:4000/debug/mode -H 'content-type: application/json' -d '{"mode":"patched"}'
./bin/audit run --policy ../sandbox/roles.yaml                # all green, hashes MATCH -> 100/100 A
```

A drifted tool stays `DRIFT` in every scan until it is restored or re-pinned with `--repin`. Baselines are scoped by MCP URL.

## How a scan runs

1. **Load** `roles.yaml` (role order sets the matrix columns) and the OpenAPI spec.
2. **List MCP tools** as `mcp.pin_with_role`.
3. **Plan**: run the explicit rules, then generate `auto-*` rules for GET operations that have `x-required-role: public|user|admin` and examples for all path parameters. Operations marked `x-sentinel-skip` are ignored. Uncovered operations and tools become `info` coverage notes. REST rules with unsafe methods run only with `unsafe: true`.
4. **Run concurrently**: the MCP inspector (pin, drift, hygiene) and the matrix worker pool. The pool keeps one MCP session per role, accepts JSON and SSE responses, and never follows redirects.
5. **Score**: start at 100 and subtract once per affected rule or tool at its worst severity (critical 20, high 10, medium 5, low 2). Grades: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 50, otherwise F.
6. **Persist** to SQLite and print the report.

Every finding has `id`, `severity`, `owasp_mcp_id`, `category`, `title`, `expected`, `observed` and `remediation_snippet`. Drift findings also include a structured `diff`. Finding IDs are stable across scans (for example `AUTHZ-<rule>-<role>` or `DRIFT-<tool>`).

## Layout

```
cmd/audit/            cobra CLI
internal/policy/      roles.yaml loader + validation
internal/openapi/     minimal OpenAPI 3.x operation reader
internal/mcp/         Streamable HTTP JSON-RPC client (JSON + SSE)
internal/pin/         canonical JSON, SHA-256, structural diff
internal/planner/     rules + spec + tools -> checks; auto rules; coverage
internal/matrix/      worker pool, rate limiter, deterministic Evaluate()
internal/inspector/   baseline pinning, drift, poisoning, hygiene
internal/remediate/   fix snippets per finding type
internal/report/      score, terminal tables, Markdown report
internal/api/         audit serve: REST + SSE, demo proxy, CORS
internal/scan/        orchestration; emits model.Event (ready for SSE)
internal/store/       SQLite persistence
```

## Local API (`audit serve`)

```bash
./bin/audit serve --policy ../sandbox/roles.yaml --sandbox-url http://localhost:4000
```

Serves `POST/GET /api/scans`, `GET /api/scans/{id}`, `GET /api/scans/{id}/stream` (SSE), `GET /api/scans/{id}/report.md`, `GET /api/tools` and allowlisted `/api/demo/*` sandbox controls on `127.0.0.1:8080`. It accepts the same scan flags as `run`, plus `--addr` (loopback only), `--db`, `--sandbox-url` and `--origin`. Contract: [docs/SPEC.md §5](../docs/SPEC.md#5-engine-api-contract-audit-serve-implemented-in-phase-2).

## Identity-hop checks

- **Row ownership** (`row_owner` on a rule): every row returned to a non-exempt allowed role must carry that role's attribute (e.g. `tenant_id` = `attrs.tenant`), at any depth. Otherwise `CROSS_TENANT_LEAK` (critical, MCP10) with the foreign row ids, even on 200.
- **REST ↔ MCP parity** (`parity_with` on an MCP rule): after the matrix, the tool is compared with its REST twin per role. REST denied but MCP allowed, or MCP returned row ids REST didn't, is `DELEGATION_BYPASS` (critical, MCP01).
- **Session binding** (`probes.session_binding`, `internal/probes/session.go`): open a stateful session as the owner, replay its `Mcp-Session-Id` as the attacker. Being served is `SESSION_HIJACK` (critical, MCP07).
- **Token audience** (`target.oauth`, `internal/probes/audience.go`): RFC 9728 metadata must name the resource and an authorization server; a token minted for the MCP resource must work (control); one minted for `foreign_resource` must be rejected. Otherwise `TOKEN_AUDIENCE` (high/medium, MCP01).

Findings carry `evidence` (foreign row ids, identity hop chain) that the Markdown report and `--details` print. Hop identities come from the target's own `X-Effective-Principal` / `effective_principal` reporting and are display-only: no verdict depends on them.

## Roadmap

- stdio transport for MCP servers that run locally.
- Drafting a starting `roles.yaml` from an OpenAPI spec.
- A ready-made GitHub Action (see the CI example in the root README).

See [docs/PLAN.md](../docs/PLAN.md) for details and status.
