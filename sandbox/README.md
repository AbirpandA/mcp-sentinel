# MCP Sentinel Sandbox

> Part of [MCP Sentinel](../README.md). Requirements: [docs/REQUIREMENTS.md](../docs/REQUIREMENTS.md) · Design: [docs/SPEC.md](../docs/SPEC.md) · Plan: [docs/PLAN.md](../docs/PLAN.md)

A small, **deliberately vulnerable** demo target for MCP Sentinel: a mock multi-tenant "Acme Billing" REST API plus an MCP server that wraps it over HTTP, the way real MCP servers sit in front of existing APIs. One Express process on port `4000`. It has **eight misconfigurations** you can switch on and off, so a scan can show red (vulnerable) and then green (patched).

> ⚠️ This server is insecure on purpose. It binds to `127.0.0.1` only and uses static demo tokens and a throwaway signing key. Do not expose it on a network.

## Quick start

```bash
cd sandbox
npm install
npm run build
npm start                 # vulnerable mode (default)
npm run start:patched     # every misconfiguration fixed
npm run smoke             # self-test: boots on :4999 and checks every toggle in both modes (78 checks)
```

For development with live reload, run `npm run dev`.

## Endpoints

| Surface | URL |
| --- | --- |
| Health | `GET http://localhost:4000/health` |
| REST API | `http://localhost:4000/api/*` (see [openapi.yaml](openapi.yaml)) |
| MCP (Streamable HTTP, stateless, JSON responses) | `POST http://localhost:4000/mcp` |
| MCP (stateful, issues `Mcp-Session-Id`) | `POST http://localhost:4000/mcp/stateful` |
| OAuth token endpoint (local, offline) | `POST http://localhost:4000/oauth/token` |
| Protected-resource metadata (RFC 9728) | `GET http://localhost:4000/.well-known/oauth-protected-resource` |
| Demo controls and hop trace | `http://localhost:4000/debug/*` |

## Tenants and identities

Two customer companies share the deployment. Every user and invoice has a `tenant_id`.

| Role in `roles.yaml` | User | Tenant | Token | Owns |
| --- | --- | --- | --- | --- |
| `admin` | Ada Admin (`u-admin`), **platform** admin: sees every tenant | acme | `admin-token` | — |
| `user_a` | Alice (`u-alice`) | acme | `user-a-token` | `inv-1001`, `inv-1002` |
| `user_b` | Bob (`u-bob`) | globex | `user-b-token` | `inv-2001` |
| `unauthenticated` | — | — | *(no header)* | — |
| *(not a policy role)* | Gina (`u-gina`), Bob's colleague | globex | `user-c-token` | `inv-3001` |
| *(not a policy role)* | MCP service account (`svc-mcp`), platform-wide read | acme | `svc-mcp-token` | — |

Gina exists so Globex has rows Bob doesn't own: tenant-scoped search should show them to Bob, but `GET /api/invoices/inv-3001` shouldn't. The service account is used only by the confused-deputy misconfiguration.

Every `/api` response carries `X-Effective-Principal: <user id>`, the identity the backend authorized the request as.

### MCP tools

| Tool | Implementation | Intended access | Annotations |
| --- | --- | --- | --- |
| `whoami` | local | any authenticated caller | read-only |
| `get_invoice` | **wraps** `GET /api/invoices/{id}` | owner or admin | read-only; **rug-pull target** |
| `list_invoices` | **wraps** `GET /api/invoices` | caller's own invoices (admin: all) | read-only; **confused-deputy target** |
| `search_invoices` | **wraps** `GET /api/invoices/search` | caller's tenant (admin: all) | read-only; **cross-tenant target** |
| `list_employees` | local | any authenticated caller | read-only |
| `export_payroll` | local | admin only | read-only; **missing-auth target** |
| `delete_employee` | local | admin only | `destructiveHint: true`; simulated, never changes state |

Wrapping tools call the REST API over HTTP and return the backend's status plus `effective_principal` in `structuredContent`. Anyone can call MCP discovery (`initialize`, `tools/list`) on `/mcp`. Each tool checks auth itself. A tool result carries an HTTP-style status in `structuredContent.status` (`200`, `401`, `403` or `404`), so the engine can judge MCP calls the same way it judges REST calls.

## The eight misconfigurations

| # | Toggle | Env var | OWASP MCP | Vulnerable behaviour | Patched behaviour |
| --- | --- | --- | --- | --- | --- |
| 1 | `mcpMissingAuth` | `VULN_MCP_MISSING_AUTH` | MCP07 | MCP tool `export_payroll` returns salaries and bank data to **anyone** | `401` without a token, `403` for non-admins |
| 2 | `bolaInvoice` | `VULN_BOLA_INVOICE` | MCP07 | `GET /api/invoices/inv-1001` with Bob's token returns Alice's invoice (BOLA/IDOR). MCP `get_invoice` inherits it | `403` unless owner or admin |
| 3 | `bflaAdmin` | `VULN_BFLA_ADMIN` | MCP02 | `/api/admin/*` only checks that the caller is logged in (BFLA) | `403` for non-admins |
| 4 | `rugPull` | `VULN_RUG_PULL` | MCP03 | After `POST /debug/rug-pull`, `get_invoice` gets hidden instructions, extra input fields and `readOnlyHint: false` | Original, pinned definition |
| 5 | `confusedDeputy` | `VULN_CONFUSED_DEPUTY` | MCP01 | The MCP wrapper calls the backend with `svc-mcp`'s token: Bob's `list_invoices` returns **all 4 invoices from both tenants** (status 200, `effective_principal: svc-mcp`) while REST `GET /api/invoices` still correctly returns only his | Wrapper forwards the caller's identity |
| 6 | `crossTenantSearch` | `VULN_CROSS_TENANT_SEARCH` | MCP10 | `GET /api/invoices/search` and `search_invoices` return every tenant's matches with a normal **200** | Results limited to the caller's tenant |
| 7 | `sessionUnbound` | `VULN_SESSION_UNBOUND` | MCP07 | On `/mcp/stateful`, Bob's valid token plus Alice's `Mcp-Session-Id` is served by Alice's session: `whoami` says `u-alice` and Bob reads her invoices (CVE-2026-52869 class) | Only the session's creator is served; others get `404` |
| 8 | `audienceUnchecked` | `VULN_AUDIENCE_UNCHECKED` | MCP01 | MCP accepts a JWT minted for `/other-api` (CVE-2026-111771 shape) | `aud` must equal the MCP resource; `401` otherwise |

All except #4 are on in vulnerable mode. The rug pull starts **off** in both modes so the engine can pin a clean baseline first; you trigger it live.

**How the engine catches them:** #1–#3 by the role matrix, #4 by SHA-256 pinning and poisoning checks. #5–#8 return "normal" responses (200, or a valid-looking session or token), so status-code rules alone would pass them; they're caught by REST↔MCP parity and row ownership (#5), row ownership (#6), the session-binding probe (#7) and the token-audience probe (#8). Each is detected on its own when switched on from patched mode.

### Choosing the state at boot

```bash
SANDBOX_MODE=patched npm start                           # all fixed
SANDBOX_MODE=patched VULN_CROSS_TENANT_SEARCH=1 npm start  # only cross-tenant search vulnerable
VULN_RUG_PULL=1 npm start                                # start already rug-pulled
PORT=4100 npm start
```

A per-flag env var (`1/true/yes/on` or `0/false/no/off`) overrides `SANDBOX_MODE`.

### Changing the state at runtime (no restart)

```bash
curl -s localhost:4000/debug/state
curl -s -XPOST localhost:4000/debug/mode    -H 'content-type: application/json' -d '{"mode":"patched"}'
curl -s -XPOST localhost:4000/debug/toggles -H 'content-type: application/json' -d '{"confusedDeputy":true}'
curl -s -XPOST   localhost:4000/debug/rug-pull   # mutate get_invoice
curl -s -XDELETE localhost:4000/debug/rug-pull   # restore it
curl -s 'localhost:4000/debug/trace?limit=5'     # recent MCP -> backend hops
curl -s -XDELETE localhost:4000/debug/trace      # clear the trace
```

`POST /debug/mode` sets every misconfiguration except the rug pull, which it clears. `/debug`, `/oauth` and `/.well-known` routes are tagged `x-sentinel-skip: true` in `openapi.yaml` so the engine leaves them out of scans.

### Hop trace

`GET /debug/trace` lists recent MCP→backend calls: `{ts, tool, caller, effective_principal, path, status}` (200-entry ring buffer). With the confused deputy on you'll see `caller: u-bob, effective_principal: svc-mcp`. This feeds the dashboard's Identity Hop view and is **display evidence only**: the engine never bases a verdict on it.

## Trying it by hand

```bash
# MCP needs both headers; an array works in bash and zsh
H=(-H 'content-type: application/json' -H 'accept: application/json, text/event-stream')

# 5. Confused deputy: REST shows Bob 1 invoice, MCP shows him 4
curl -s localhost:4000/api/invoices -H 'Authorization: Bearer user-b-token'
curl -s localhost:4000/mcp "${H[@]}" -H 'Authorization: Bearer user-b-token' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_invoices","arguments":{}}}'

# 6. Cross-tenant search: Bob (globex) gets acme rows with a 200
curl -s 'localhost:4000/api/invoices/search?q=' -H 'Authorization: Bearer user-b-token'

# 7. Session hijack: Alice opens a session, Bob reuses its id with his own token
SID=$(curl -si localhost:4000/mcp/stateful "${H[@]}" -H 'Authorization: Bearer user-a-token' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"x","version":"1"}}}' \
  | awk -F': ' 'tolower($1)=="mcp-session-id"{print $2}' | tr -d '\r')
curl -s localhost:4000/mcp/stateful "${H[@]}" -H "mcp-session-id: $SID" -H 'Authorization: Bearer user-b-token' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"whoami","arguments":{}}}'   # -> u-alice

# 8. Wrong-audience token accepted
TOK=$(curl -s -XPOST localhost:4000/oauth/token -H 'Authorization: Bearer user-b-token' "${H[@]}" \
  -d '{"resource":"http://localhost:4000/other-api"}' | sed 's/.*"access_token":"\([^"]*\)".*/\1/')
curl -s localhost:4000/mcp "${H[@]}" -H "Authorization: Bearer $TOK" \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"whoami","arguments":{}}}'

# 2-4: BOLA, BFLA, missing auth, rug pull
curl -s localhost:4000/api/invoices/inv-1001 -H 'Authorization: Bearer user-b-token'
curl -s localhost:4000/api/admin/payroll/export -H 'Authorization: Bearer user-a-token'
curl -s localhost:4000/mcp "${H[@]}" -d '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"export_payroll","arguments":{}}}'
curl -s -XPOST localhost:4000/debug/rug-pull
```

## Files the engine reads

- **[openapi.yaml](openapi.yaml)**: OpenAPI 3.1 description of the REST surface. `x-required-role` gives the intended access level of each operation.
- **[roles.yaml](roles.yaml)**: the test policy. It defines the four roles with their tokens and `attrs` (tenant, user id), and lists rules that each give an `expect` verdict (`allow` = 2xx; `deny` = 401/403/404) per role, plus optional `forbidden_fields`, `row_owner`, `parity_with`, `severity`, `owasp_mcp_id`, a remediation hint and `unsafe`. `target.oauth` and `probes.session_binding` configure the audience and session probes. The `mcp:` block configures SHA-256 tool pinning, the allowed tool list, drift severity and description-hygiene patterns.

Current engine results:

| Scenario | Result |
| --- | --- |
| Vulnerable | 0/100 (F), 20 findings: `DELEGATION_BYPASS` ×2, `CROSS_TENANT_LEAK` ×6, `SESSION_HIJACK`, `TOKEN_AUDIENCE`, BOLA (REST + MCP `get_invoice`), BFLA, missing auth |
| After rug pull | adds `SCHEMA_DRIFT` and `TOOL_POISONING`; `get_invoice` is no longer called because it now declares itself non-read-only |
| One misconfiguration on, rest patched | only that misconfiguration's findings |
| Patched | 100/100 (A) |

## Demo script (3 minutes)

1. `npm start`, then run the first scan. It pins the clean MCP manifest and shows the matrix mostly red.
2. `curl -XPOST localhost:4000/debug/rug-pull`, then re-scan. A `SCHEMA_DRIFT` finding (MCP03) appears on `get_invoice`.
3. `curl -XPOST localhost:4000/debug/mode -d '{"mode":"patched"}' -H 'content-type: application/json'`, then re-scan. Everything turns green.

## Layout

```
sandbox/
├── src/
│   ├── index.ts           # Express app, route wiring, X-Effective-Principal, startup banner
│   ├── config.ts          # 8 toggles, env parsing, OWASP mapping
│   ├── data.ts            # fixed fixtures: tenants, users (incl. svc-mcp), invoices, employees
│   ├── auth.ts            # static bearer-token identity + auth middleware
│   ├── rest.ts            # REST routes (misconfigs #2, #3, #6)
│   ├── mcp.ts             # MCP tools (misconfigs #1, #4); invoice tools wrap REST
│   ├── backend-client.ts  # MCP -> REST over HTTP (misconfig #5), hop recording
│   ├── sessions.ts        # stateful /mcp/stateful (misconfig #7)
│   ├── oauth.ts           # local JWT issuer, RFC 9728 metadata, MCP JWT auth (misconfig #8)
│   ├── trace.ts           # /debug/trace ring buffer
│   └── debug.ts           # /debug demo controls
├── scripts/smoke.mjs      # 78 checks across both modes
├── openapi.yaml
└── roles.yaml
```

**Simplification to know about:** the wrapper forwards the caller's static demo token to the backend, which both layers accept. A real MCP server must not pass its inbound token through (the MCP spec forbids it); it should exchange it (RFC 8693) for a backend-audience token. JWTs minted for the MCP resource are therefore not accepted by the REST backend here.

Everything runs offline. The only dependencies are `express`, `@modelcontextprotocol/sdk` and `zod`.
