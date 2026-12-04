# MCP Sentinel — API & MCP Security Posture Auditor

## Repo Map
- `sandbox/`: Demo target (Express REST API + MCP server) with toggleable misconfigurations. Runs on `:4000`.
- `engine/`: Go CLI + local API/SSE server + SQLite. Runs on `:8080`.
- `dashboard/`: Next.js App Router + Tailwind UI. Runs on `:3000`.
- `docs/SPEC.md`: Full architecture, data models, and demo scenarios. Read before starting new modules.
- `docs/REQUIREMENTS.md`: Requirement IDs, acceptance criteria, tech stack, file → logic map. Update statuses when a feature lands.
- `docs/PLAN.md`: Phase plan and checkboxes. Tick items as they are committed.
- `fixtures/py-sdk-session/`: CVE-2026-52869 fixture on the official Python SDK (`fetch-wheels.sh` once, then `verify.sh`).
- `scripts/`: `demo.sh start|check|stop` (end-to-end preflight) and `record-demo.mjs` (backup video).
- `docs/DEMO.md` is the presenter's private talk track: git-ignored, never commit it.

## Commands (Run before marking any task done)
- Everything at once: `make test` (the same checks as CI). `make` lists all targets.
- Go engine: `cd engine && go vet ./... && go test -count=1 -race ./... && go build ./...` (`-count=1` matters: some tests read `../sandbox/*` files, and Go's test cache doesn't notice when those change)
- Dashboard: `cd dashboard && npm test && npm run typecheck && npm run build`
- Sandbox: `cd sandbox && npm run build && npm run smoke`

## Non-Negotiables
- Zero external cloud dependencies: everything must run 100% offline on `localhost`.
- Deterministic verdicts: never use an LLM to decide Pass/Fail; use code-based policy and SHA-256 schema checks.
- Keep `engine/` and `dashboard/` decoupled via JSON REST + SSE (`/api/scans/:id/stream`). The contract is pinned by `contract/*.json`: change the Go model, run `go test ./internal/report -run Contract -update`, then update `dashboard/lib/types.ts` until `npm test` passes.
- Every finding must include: `id`, `severity`, `owasp_mcp_id`, `expected`, `observed`, and `remediation_snippet`.

## commits and PRs
- Each commit must be atomic and self-contained; no "fixes" in later commits.
- Test-driven: write the failing test first, commit test + implementation together once green.
- No `Co-Authored-By` trailers in commit messages.
- Each PR must be scoped to a single feature or bug fix; no "kitchen sink" PRs.
- Every PR must include a screenshot or screencast of the feature working on `localhost` (or a failing test case for a bug fix).
- PRs must be reviewed and approved by at least one other team member before merging.
- Run go test ./..., npm run build, or hit your live localhost:4000 endpoint and inspect the output before finishing a slice.