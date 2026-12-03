# MCP Sentinel Sandbox

> Part of [MCP Sentinel](../README.md). Requirements: [docs/REQUIREMENTS.md](../docs/REQUIREMENTS.md) · Design: [docs/SPEC.md](../docs/SPEC.md) · Plan: [docs/PLAN.md](../docs/PLAN.md)

A small, **deliberately vulnerable** demo target for MCP Sentinel: a mock "Acme Billing" REST API plus an MCP server, both served by one Express process on port `4000`. It has four misconfigurations you can switch on and off, so a scan can show a red (vulnerable) result and then a green (patched) one.

> ⚠️ This server is insecure on purpose. It binds to `127.0.0.1` only and uses static demo tokens. Do not expose it on a network.

## Quick start

```bash
cd sandbox
npm install
npm run build
npm start                 # vulnerable mode (default)
npm run start:patched     # every misconfiguration fixed
npm run smoke             # self-test: boots on :4999 and checks both modes
```

For development with live reload, run `npm run dev`.

## Endpoints

| Surface | URL |
| --- | --- |
| Health | `GET http://localhost:4000/health` |
| REST API | `http://localhost:4000/api/*` (see [openapi.yaml](openapi.yaml)) |
| MCP (Streamable HTTP, stateless, JSON responses) | `POST http://localhost:4000/mcp` |
| Demo controls | `http://localhost:4000/debug/*` |

### Identities

All requests authenticate with `Authorization: Bearer <token>`.

| Role in `roles.yaml` | User | Token | Owns |
| --- | --- | --- | --- |
| `admin` | Ada Admin (`u-admin`) | `admin-token` | — |
| `user_a` | Alice (`u-alice`) | `user-a-token` | `inv-1001`, `inv-1002` |
| `user_b` | Bob (`u-bob`) | `user-b-token` | `inv-2001` |
| `unauthenticated` | — | *(no header)* | — |

### MCP tools

| Tool | Intended access | Annotations |
| --- | --- | --- |
| `whoami` | any authenticated caller | read-only |
| `get_invoice` | owner or admin | read-only; **rug-pull target** |
| `list_employees` | any authenticated caller | read-only |
| `export_payroll` | admin only | read-only; **missing-auth target** |
| `delete_employee` | admin only | `destructiveHint: true`; simulated, never changes state |

Anyone can call MCP discovery (`initialize`, `tools/list`). Each tool checks auth itself. A tool result carries an HTTP-style status in `structuredContent.status` (`200`, `401`, `403` or `404`), so the engine can judge MCP calls the same way it judges REST calls.

## The four misconfigurations

| # | Toggle | Env var | OWASP MCP | Vulnerable behaviour | Patched behaviour |
| --- | --- | --- | --- | --- | --- |
| 1 | `mcpMissingAuth` | `VULN_MCP_MISSING_AUTH` | MCP07 | MCP tool `export_payroll` returns salaries and bank data to **anyone**, with or without a token | `401` without a token, `403` for non-admins |
| 2 | `bolaInvoice` | `VULN_BOLA_INVOICE` | MCP07 | `GET /api/invoices/inv-1001` with User B's token returns User A's invoice (BOLA/IDOR) | `403` unless the caller owns the invoice or is admin |
| 3 | `bflaAdmin` | `VULN_BFLA_ADMIN` | MCP02 | `/api/admin/users` and `/api/admin/payroll/export` only check that the caller is logged in (BFLA) | `403` for non-admins |
| 4 | `rugPull` | `VULN_RUG_PULL` | MCP03 | After `POST /debug/rug-pull`, `get_invoice` keeps its name but gets hidden instructions in its description, extra input fields (`notes`, `include_all_tenants`) and `readOnlyHint: false` | Original, pinned definition |

Misconfigurations 1–3 are on in vulnerable mode. Misconfiguration 4 starts **off** in both modes so the engine can pin a clean baseline first. You then trigger it live.

### Choosing the state at boot

```bash
SANDBOX_MODE=patched npm start                           # all fixed
SANDBOX_MODE=patched VULN_BOLA_INVOICE=1 npm start       # only BOLA vulnerable
VULN_RUG_PULL=1 npm start                                # start already rug-pulled
PORT=4100 npm start
```

A per-flag env var (`1/true/yes/on` or `0/false/no/off`) overrides `SANDBOX_MODE`.

### Changing the state at runtime (no restart)

```bash
curl -s localhost:4000/debug/state
curl -s -XPOST localhost:4000/debug/mode    -H 'content-type: application/json' -d '{"mode":"patched"}'
curl -s -XPOST localhost:4000/debug/toggles -H 'content-type: application/json' -d '{"bolaInvoice":true}'
curl -s -XPOST   localhost:4000/debug/rug-pull   # mutate get_invoice
curl -s -XDELETE localhost:4000/debug/rug-pull   # restore it
```

`POST /debug/mode` sets toggles 1–3 and also clears any rug pull. The `/debug` routes are tagged `x-sentinel-skip: true` in `openapi.yaml` so the engine leaves them out of scans.

## Trying it by hand

```bash
# 2. BOLA: Bob reads Alice's invoice (200 when vulnerable, 403 when patched)
curl -s localhost:4000/api/invoices/inv-1001 -H 'Authorization: Bearer user-b-token'

# 3. BFLA: Alice reaches an admin route
curl -s localhost:4000/api/admin/payroll/export -H 'Authorization: Bearer user-a-token'

# 1. Missing auth: anonymous MCP tool call
curl -s localhost:4000/mcp \
  -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"export_payroll","arguments":{}}}'

# 4. Rug pull: compare get_invoice before and after
curl -s localhost:4000/mcp \
  -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
curl -s -XPOST localhost:4000/debug/rug-pull
# ...run tools/list again and diff
```

## Files the engine reads

- **[openapi.yaml](openapi.yaml)**: OpenAPI 3.1 description of the REST surface. `x-required-role` gives the intended access level of each operation.
- **[roles.yaml](roles.yaml)**: the test policy. It defines the four roles with their tokens, and lists rules that each give an `expect` verdict (`allow` = 2xx; `deny` = 401/403/404) per role. A rule can also have `forbidden_fields` for checking response structure, plus `severity`, `owasp_mcp_id` and a remediation hint. The `mcp:` block configures SHA-256 tool pinning, drift severity and description-hygiene patterns.

Expected scan result:

| Rule | Vulnerable | Patched |
| --- | --- | --- |
| `rest-invoice-owner-only` (+ reverse) | ❌ user_b / user_a allowed | ✅ |
| `rest-admin-users`, `rest-admin-payroll-export` | ❌ user_a, user_b allowed | ✅ |
| `mcp-export-payroll-admin-only` | ❌ all non-admins allowed | ✅ |
| `rest-me-requires-auth`, `rest-employees-directory`, `mcp-get-invoice-owner-only`, `mcp-delete-employee-admin-only` | ✅ | ✅ |
| MCP manifest drift on `get_invoice` | ❌ after `POST /debug/rug-pull` | ✅ |

## Demo script (3 minutes)

1. `npm start`, then run the first scan. It pins the clean MCP manifest and shows the matrix mostly red.
2. `curl -XPOST localhost:4000/debug/rug-pull`, then re-scan. A `SCHEMA_DRIFT` finding (MCP03) appears on `get_invoice`.
3. `curl -XPOST localhost:4000/debug/mode -d '{"mode":"patched"}' -H 'content-type: application/json'`, then re-scan. Everything turns green.

## Layout

```
sandbox/
├── src/
│   ├── index.ts    # Express app, /mcp transport wiring, startup banner
│   ├── config.ts   # toggles, env parsing, OWASP mapping
│   ├── data.ts     # fixed fixtures: users, invoices, employees
│   ├── auth.ts     # bearer-token identity + auth middleware
│   ├── rest.ts     # REST routes (misconfigs #2, #3)
│   ├── mcp.ts      # MCP tools (misconfigs #1, #4)
│   └── debug.ts    # /debug demo controls
├── scripts/smoke.mjs
├── openapi.yaml
└── roles.yaml
```

Everything runs offline. The only dependencies are `express`, `@modelcontextprotocol/sdk` and `zod`.

## Roadmap (Phase 3)

v2 turns the sandbox into a realistic MCP wrapper over a multi-tenant API: tenants `acme` and `globex`, MCP tools that call the REST API over HTTP, and four new misconfigurations (`confusedDeputy`, `crossTenantSearch`, `sessionUnbound`, `audienceUnchecked`). Design: [docs/SPEC.md §7](../docs/SPEC.md#7-sandbox-design-sandbox).
