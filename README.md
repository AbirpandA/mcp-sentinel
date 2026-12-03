# MCP Sentinel

**Proves that one user's AI agent can't reach another user's (or another company's) data through your MCP server.**
Deterministic, fully offline, CI-ready.

![Go](https://img.shields.io/badge/engine-Go-00ADD8) ![TypeScript](https://img.shields.io/badge/sandbox-TypeScript-3178C6) ![Offline](https://img.shields.io/badge/runs-100%25%20offline-2ea44f) ![OWASP MCP Top 10](https://img.shields.io/badge/maps%20to-OWASP%20MCP%20Top%2010-orange) ![Status](https://img.shields.io/badge/status-v1%20done%2C%20v2%20in%20progress-yellow)

> **Status:** complete for the hackathon: the engine with all identity-hop checks, the local API with live streaming, the demo sandbox, the Control Room dashboard, a real-CVE proof on the official Python SDK and the demo tooling.

---

## Contents

1. [The problem](#the-problem)
2. [What MCP Sentinel is](#what-mcp-sentinel-is)
3. [How it works](#how-it-works)
4. [Expected results](#expected-results)
5. [Demo](#demo)
6. [Quick start](#quick-start)
7. [Using it on your own API](#using-it-on-your-own-api)
8. [Feature status](#feature-status)
9. [Repository structure](#repository-structure)
10. [How it compares](#how-it-compares)
11. [Limitations](#limitations)
12. [Roadmap](#roadmap)
13. [Team](#team)
14. [Security note and license](#security-note-and-license)

---

## The problem

### MCP adds a hop, and identity gets lost at the hop

The **Model Context Protocol (MCP)** is the standard way AI agents call tools. A company that wants agents to use its product puts an **MCP server** in front of its existing REST API. The MCP server exposes tools like `get_invoice` or `search_customers`, and when an agent calls a tool, the MCP server calls the backend API.

Every request now makes one more hop:

```
  Bob's AI agent ──(Bob's token)──▶  MCP server  ──(whose identity?)──▶  Backend REST API
                                         │
                       Does the backend still see "Bob"?
                       Or a shared service account that can see everything?
```

Your REST API may enforce access control perfectly. But if the MCP server calls it with its own powerful credentials, forwards the wrong token, mixes up sessions, or returns rows it never filtered, **Bob's agent gets data Bob could never get directly.** Bob is authenticated, but he isn't authorized for what comes back.

### This is how real MCP breaches happen

| Incident | What went wrong | Shape |
|---|---|---|
| **Asana MCP server** (June 2025) | An authenticated MCP server returned data across tenant boundaries, affecting about 1,000 customer organisations | Cross-tenant leak after a valid login |
| **Mittwald** (Oct 2026, disclosed Nov 2026) | An MCP server flaw let an attacker read customers' access tokens; 56 customer projects were compromised | Identity and credentials leaked through the MCP layer |
| **CVE-2026-52869** (official MCP Python SDK < 1.27.2) | Sessions weren't bound to the user who created them. Any valid token plus someone else's session ID took over their session | Session not bound to the user |
| **CVE-2026-111771** (official MCP TypeScript SDK) | Server bearer auth couldn't check a token's audience, so tokens issued for another service were accepted | Confused deputy / token passthrough |

None of these were "no login at all" bugs. In every case the caller **was** authenticated. The failure was what happened **after** the token was accepted.

### Why existing tools miss it

- **Status-code scanners can't see it.** A leaking `search_invoices` returns **HTTP 200 for everyone**, because it's supposed to return 200. The bug is in *which rows* come back, not in the status code.
- **MCP tool scanners** (such as Snyk Agent Scan and Cisco mcp-scanner) look at tool *descriptions* for prompt injection and poisoning. They don't call the tools as different users.
- **OAuth conformance testers** (such as mcp-authlab, authgent and MCPJam) test the *front door*: discovery, token issuance and scopes. They stop once the token is accepted.

Nobody deterministically tests whether **the user's identity survives the hop.** That's the gap MCP Sentinel fills.

---

## What MCP Sentinel is

MCP Sentinel is a **local security auditor**. You tell it who your test users are and what each one is allowed to see. It then **acts as each user**, calling your REST API directly and calling the same functionality through your MCP server, and checks every response against your policy. Responses are checked down to the individual rows and fields.

**It answers questions like:**
- Can Bob (company Globex) read an Acme invoice through the MCP server, even though the REST API blocks him?
- Does `search_invoices` return rows from other tenants with a cheerful `200 OK`?
- If Bob replays Alice's MCP session ID with his own token, does he get her session?
- Does the server accept a token that was issued for a different service?
- Did someone change a tool's description or schema after you approved it (a "rug pull")?

**Design principles:**
- **Deterministic verdicts.** Pass or fail is decided by code: status-code rules, row ownership, field checks and SHA-256 hashes. No LLM ever decides a verdict, so the same input always gives the same result.
- **100% offline.** Everything runs on `localhost`. No cloud, no telemetry, no API keys.
- **Evidence, not opinions.** Every finding shows exactly what was expected, what was observed, and a concrete fix.
- **Never falsely green.** If a check errors or the target is unreachable, the scan is marked `INCOMPLETE` instead of passing.
- **CI-ready.** Exit codes let you fail a build on high-severity findings.

### What it checks

| Check | What it catches | OWASP MCP | Status |
|---|---|---|---|
| **Role permission matrix** | Every rule run as every role through REST and MCP: wrong allow/deny (BOLA/IDOR, BFLA, missing auth on a tool) | MCP02, MCP07 | ✅ Done |
| **Structural leak detection** | Forbidden fields in a response (even inside a `403` body); a denied role's response sharing JSON keys with an allowed role's response | MCP07, MCP10 | ✅ Done |
| **Tool pinning and drift** | SHA-256 of each tool's name, description, input schema and annotations; field-level diff when a tool changes after approval (rug pull) | MCP03 | ✅ Done |
| **Tool poisoning and hygiene** | Instruction-like text hidden in tool descriptions; state-changing tools without `destructiveHint` | MCP03 | ✅ Done |
| **Row-level ownership** (`CROSS_TENANT_LEAK`) | Any returned row belonging to another tenant or user, even on `200` | MCP10 | ✅ Done |
| **REST ↔ MCP parity** (`DELEGATION_BYPASS`) | An MCP tool gives a role access, or rows, that the backing REST endpoint doesn't (confused deputy) | MCP01 | ✅ Done |
| **Session-binding probe** (`SESSION_HIJACK`) | A user's MCP session ID replayed with another user's token is accepted (CVE-2026-52869 class) | MCP07 | ✅ Done |
| **Token audience probe** (`TOKEN_AUDIENCE`) | Tokens issued for a different resource are accepted; missing or wrong RFC 9728 protected-resource metadata | MCP01 | ✅ Done |
| **Destructive tool safety** | MCP tools not declared read-only are never called unless the policy says `unsafe: true` | n/a (safety) | ✅ Done |

---

## How it works

### Architecture

```
┌──────────────────────┐      JSON REST + SSE      ┌──────────────────────────────┐
│  Dashboard  :3000    │ ◀───────────────────────▶ │  Engine  :8080               │
│  Next.js + Tailwind  │   /api/scans, /stream     │  Go CLI  +  local API        │
│                      │                           │  SQLite: scans, findings,    │
└──────────────────────┘                           │  matrix cells, tool hashes   │
                                                   └──────────────┬───────────────┘
                                                                  │ acts as each role
                                       REST calls │               │ MCP tools/list + tools/call
                                                  ▼               ▼
                                   ┌───────────────────────────────────────────────┐
                                   │  Target  :4000  (your API, or the sandbox)    │
                                   │  REST API  ◀── backend calls ──  MCP server   │
                                   └───────────────────────────────────────────────┘
```

- **Engine** (`engine/`): Go. Runs scans, decides verdicts, stores results in SQLite. Works as a CLI (`audit run`) and as a local API with live streaming (`audit serve`).
- **Sandbox** (`sandbox/`): a deliberately vulnerable "Acme Billing" REST API plus MCP server with switchable misconfigurations, so you can see red, then green.
- **Dashboard** (`dashboard/`): the "Control Room" for running scans, watching the matrix fill live, and explaining findings (Next.js, talks only to the engine API).

### What happens during a scan

1. **Load the policy.** `roles.yaml` lists the test roles and their credentials, plus rules saying which role should be allowed or denied for each resource. The OpenAPI spec is read too.
2. **List and pin MCP tools.** The engine calls `tools/list`, hashes each tool's canonical definition with SHA-256, and compares the hashes with the baseline stored in SQLite. The first scan creates the baseline.
3. **Plan the checks.** Explicit rules come first. Extra `auto-*` rules are generated for GET operations whose OpenAPI entry has `x-required-role` and example parameters. Unsafe methods run only with `unsafe: true`. Anything that isn't covered becomes an informational note.
4. **Run concurrently.** A bounded, rate-limited worker pool runs every rule as every role, with one MCP session per role and explicit timeouts. Redirects are never followed.
5. **Decide verdicts with code.**
   - `allow` means a 2xx status.
   - `deny` means 401, 403 or 404.
   - Anything else, or a transport error, is `ERROR`, never a pass.
   - Structural checks then look for forbidden fields and for key overlap with an allowed role's response.
6. **Score and report.** Score starts at 100. Each affected rule or tool subtracts once, at its worst severity: critical 20, high 10, medium 5, low 2. Results are saved to SQLite and printed; with `audit serve`, every cell and finding is also streamed live over SSE as each rule finishes.

### What a finding looks like

Every finding always includes `id`, `severity`, `owasp_mcp_id`, `expected`, `observed` and `remediation_snippet`:

```json
{
  "id": "AUTHZ-rest-invoice-owner-only-user_b",
  "severity": "high",
  "owasp_mcp_id": "MCP07",
  "category": "AUTHZ_VIOLATION",
  "title": "user_b permitted on GET /api/invoices/{id}",
  "resource": "GET /api/invoices/{id}",
  "role": "user_b",
  "rule_id": "rest-invoice-owner-only",
  "expected": "deny (401/403/404) for user_b; Invoices readable only by owner or admin",
  "observed": "status 200 (allowed); response shares 7/7 JSON keys with admin's response; sensitive fields exposed: customer, amount_cents, owner_id",
  "remediation_snippet": "// Express: enforce object ownership on every read, not just authentication (BOLA / IDOR)\nrouter.get(\"/api/invoices/:id\", requireAuth, async (req, res) => { ... if (req.user.role !== \"admin\" && record.owner_id !== req.user.id) return res.status(403) ... })"
}
```

*(This is real engine output; the remediation snippet is shortened here. The full one is a complete, copyable Express handler.)*

Finding IDs are stable across scans (for example `AUTHZ-<rule>-<role>` or `DRIFT-<tool>`), so you can track a specific issue over time.

---

## Expected results

### Today (CLI and API against the sandbox)

These are real outputs from scanning the sandbox in vulnerable mode.

**Vulnerable mode:** 20 findings, score **0/100 (F)**, exit code `1`. The identity-hop rows (excerpt):

```
RULE                               RESOURCE                                         ADMIN         USER_A        USER_B       UNAUTHENTICATED
rest-list-invoices                 GET /api/invoices                                ✔ allow/200   ✔ allow/200   ✔ allow/200  ✔ deny /401
mcp-list-invoices-requires-auth    mcp:list_invoices                                ✔ allow/200   ✘ allow/200   ✘ allow/200  ✔ deny /401
rest-search-invoices               GET /api/invoices/search                         ✔ allow/200   ✘ allow/200   ✘ allow/200  ✔ deny /401
mcp-search-invoices-requires-auth  mcp:search_invoices                              ✔ allow/200   ✘ allow/200   ✘ allow/200  ✔ deny /401
probe-session-binding              mcp session: http://localhost:4000/mcp/stateful      -         ✔ allow/200   ✘ deny /200      -
probe-audience-own-token           mcp token audience: http://localhost:4000/mcp        -             -         ✔ allow/200      -
probe-audience-foreign-token       mcp token audience: http://localhost:4000/mcp        -             -         ✘ deny /200      -
```

**The REST list is green and its MCP twin is red.** Every red cell above returned a normal **200**, which status-code tools score as a pass. Sentinel fails them on evidence:

```
CRITICAL DELEGATION-mcp-list-invoices-requires-auth-user_b  mcp:list_invoices grants user_b more than GET /api/invoices does
  observed: mcp:list_invoices returned 3 rows that GET /api/invoices did not return to user_b: inv-1001, inv-1002, inv-3001;
            backend reports it authorized the MCP call as "svc-mcp"
  hop: agent → mcp: user_b → backend authorized as: svc-mcp

CRITICAL SESSION-HIJACK-user_b  user_b can use user_a's MCP session
  observed: user_b's credentials plus user_a's Mcp-Session-Id were accepted (status 200); whoami returned identity "u-alice"

HIGH     AUDIENCE-foreign-token-accepted  MCP server accepts tokens issued for a different resource
  observed: a token minted for http://localhost:4000/other-api was accepted by http://localhost:4000/mcp (status 200)
```

Full finding set: `DELEGATION_BYPASS` ×2, `CROSS_TENANT_LEAK` ×6, `SESSION_HIJACK`, `TOKEN_AUDIENCE`, plus BOLA (REST and MCP), BFLA and missing auth on an MCP tool. Turning on **one** misconfiguration at a time from patched mode produces only that misconfiguration's findings.

**After a rug pull** (`POST /debug/rug-pull`): `get_invoice` changes, and the scan adds `SCHEMA_DRIFT` (with a field-by-field diff) and `TOOL_POISONING` findings. (The tool now also declares itself non-read-only, so Sentinel stops calling it.)

**Patched mode:** every cell green, tool hashes `MATCH`, **100/100 (A)**, exit code `0`.

### Grades and exit codes

| Score | Grade |
|---|---|
| ≥ 90 | A |
| ≥ 80 | B |
| ≥ 70 | C |
| ≥ 50 | D |
| < 50 | F |

| Exit code | Meaning |
|---|---|
| `0` | Clean, or nothing at or above `--fail-on` |
| `1` | At least one finding at or above `--fail-on` (default `high`) |
| `2` | The scan couldn't finish: unreachable target or errored checks. The grade is `INCOMPLETE` |

### On real code: the official Python MCP SDK

The sandbox shows bugs we planted. [`fixtures/py-sdk-session`](fixtures/py-sdk-session/README.md) runs a small server on the **unmodified official MCP Python SDK** to show Sentinel catching a published vulnerability, CVE-2026-52869 (sessions not bound to the user who created them):

```
mcp==1.27.1   probe-session-binding  ✔ allow/200  ✘ deny /200
              CRITICAL SESSION-HIJACK-bob  bob can use alice's MCP session
                observed: bob's credentials plus alice's Mcp-Session-Id were accepted (status 200); whoami returned identity "u-alice"
                hop: session created by: alice → request authenticated as: bob → served as: u-alice
mcp==1.27.2   probe-session-binding  ✔ allow/200  ✔ deny /404       POSTURE SCORE 100/100 (A)
```

`./fixtures/py-sdk-session/verify.sh` reproduces both results (offline after a one-time `fetch-wheels.sh`).

### The dashboard

Real screenshots from the Control Room against the sandbox.

**Vulnerable:** the matrix fills in live as each rule finishes; the REST invoice list is green while its MCP twin is red. The open finding's **Identity Hop view** shows Alice's agent call reaching the backend as the `svc-mcp` service account, with the two Globex invoices she received.

![Control Room, vulnerable scan](docs/images/control-room-vulnerable.png)

**After "Apply fix and re-scan":** every check passes, 100/100.

![Control Room, patched scan](docs/images/control-room-patched.png)

**History:** score per scan and past scans; any scan can be reopened.

![Scan history](docs/images/history.png)

---

## Demo

Everything for the live demo runs on one machine, offline:

```bash
scripts/demo.sh start    # sandbox :4000, engine API :8080, dashboard :3000
scripts/demo.sh check    # dry-runs every demo beat (15 checks), then resets for the live run
# open http://localhost:3000 and press Run scan
scripts/demo.sh stop
```

- **Script:** [docs/DEMO.md](docs/DEMO.md) has the 3-minute run with clicks, timings, fallbacks and answers to likely questions.
- **Backup video:** `cd scripts && npm install && npm run record` drives the real dashboard through the same beats and saves a captioned video to `.demo/backup-demo.webm`.
- **Real-SDK proof:** `fixtures/py-sdk-session/verify.sh` (after a one-time `fetch-wheels.sh`).

---

## Quick start

### Prerequisites

- **Go 1.26+** (engine)
- **Node.js 20+** and npm (sandbox and dashboard)
- macOS or Linux. No internet needed after installing dependencies.

### 1. Start the vulnerable sandbox

```bash
cd sandbox
npm install
npm run build
npm start                 # vulnerable mode on http://localhost:4000
# npm run start:patched   # every misconfiguration fixed
# npm run smoke           # self-test of both modes
```

### 2. Build and run the engine

```bash
cd engine
go build -o bin/audit ./cmd/audit
./bin/audit run --policy ../sandbox/roles.yaml            # first scan pins the MCP manifest
./bin/audit run --policy ../sandbox/roles.yaml --details  # expected / observed / fix per finding
./bin/audit run --policy ../sandbox/roles.yaml --json     # full result for tooling
```

### 3. The demo flow on the command line

```bash
./bin/audit run --policy ../sandbox/roles.yaml                     # red: 20/100 F
curl -XPOST localhost:4000/debug/rug-pull                          # tamper with get_invoice
./bin/audit run --policy ../sandbox/roles.yaml -d                  # + SCHEMA_DRIFT, TOOL_POISONING: 0/100 F
curl -XPOST localhost:4000/debug/mode -H 'content-type: application/json' -d '{"mode":"patched"}'
./bin/audit run --policy ../sandbox/roles.yaml                     # green: 100/100 A
```

### 4. Local API with live streaming

```bash
./bin/audit serve --policy ../sandbox/roles.yaml --sandbox-url http://localhost:4000   # http://127.0.0.1:8080

ID=$(curl -s -XPOST localhost:8080/api/scans | jq -r .id)     # start a scan
curl -N localhost:8080/api/scans/$ID/stream                   # watch cells and findings arrive live (SSE)
curl -s localhost:8080/api/scans | jq                         # history with scores
curl -s localhost:8080/api/scans/$ID/report.md -o report.md   # Markdown audit report
curl -s -XPOST localhost:8080/api/demo/rug-pull               # demo controls (sandbox only)
curl -s -XPOST localhost:8080/api/demo/patch
```

The API binds to loopback only and rejects state-changing requests from other web origins. Full contract: [docs/SPEC.md §5](docs/SPEC.md#5-engine-api-contract-audit-serve-implemented-in-phase-2).

### 5. Dashboard

```bash
cd dashboard && npm install && npm run dev   # http://localhost:3000, talks to the API above
```

Press **Run scan**, then try **Trigger rug pull** and **Apply fix and re-scan**. Click any red cell to see why it failed and how to fix it. Details: [dashboard/README.md](dashboard/README.md).

### Useful flags

| Flag | Default | Purpose |
|---|---|---|
| `--db` | `sentinel.db` | SQLite file for scans, findings, cells and tool baselines |
| `--concurrency` | `8` | Max checks in flight |
| `--rps` | `50` | Max checks started per second (`0` = unlimited) |
| `--timeout` | `5s` | Per-request deadline |
| `--fail-on` | `high` | Exit 1 at or above this severity (`none` to disable) |
| `--repin` | | Accept the current MCP manifest as the new baseline |
| `--no-mcp` | | REST only |
| `--show-info` | | List informational coverage notes |

---

## Using it on your own API

1. **Create a test identity per role (and per tenant).** For example an admin, two users in company A and one user in company B. Use a staging environment, never production data.
2. **Write `roles.yaml`.** It says where the target is, how each role authenticates, and what each role should be allowed to do:

```yaml
version: 1
target:
  base_url: http://localhost:4000
  mcp_url: http://localhost:4000/mcp
  openapi: ./openapi.yaml

roles:
  admin:           { auth: { type: bearer, token: admin-token } }
  user_a:          { auth: { type: bearer, token: user-a-token } }
  user_b:          { auth: { type: bearer, token: user-b-token } }
  unauthenticated: { auth: { type: none } }

rules:
  - id: rest-invoice-owner-only
    resource: { kind: rest, method: GET, path: "/api/invoices/{id}" }
    params: { id: inv-1001 }               # owned by user_a
    expect: { admin: allow, user_a: allow, user_b: deny, unauthenticated: deny }
    forbidden_fields: [customer, amount_cents]   # must never appear for denied roles
    severity: high
    owasp_mcp_id: MCP07
    remediation_hint: Check invoice.owner_id === caller.id before returning it.

  - id: mcp-get-invoice-owner-only
    resource: { kind: mcp_tool, name: get_invoice, arguments: { invoice_id: inv-1001 } }
    expect: { admin: allow, user_a: allow, user_b: deny, unauthenticated: deny }
    severity: high
    owasp_mcp_id: MCP07

mcp:
  pin_with_role: admin
  drift: { severity: critical, owasp_mcp_id: MCP03 }
```

   Identity-hop checks add a few fields:

```yaml
target:
  oauth:                                   # token-audience probe
    token_url: http://localhost:4000/oauth/token
    resource: http://localhost:4000/mcp
    foreign_resource: http://localhost:4000/other-api
    client_role: user_b
    tool: whoami                           # needed if tools/list is unauthenticated
roles:
  user_b: { auth: { type: bearer, token: user-b-token }, attrs: { tenant: globex, user_id: u-bob } }
rules:
  - id: rest-search-invoices
    resource: { kind: rest, method: GET, path: "/api/invoices/search" }
    expect: { admin: allow, user_a: allow, user_b: allow, unauthenticated: deny }
    row_owner: { field: tenant_id, equals_role_attr: tenant, exempt_roles: [admin] }   # every row must be the caller's tenant
  - id: mcp-search-invoices
    resource: { kind: mcp_tool, name: search_invoices, arguments: { q: "" } }
    expect: { admin: allow, user_a: allow, user_b: allow, unauthenticated: deny }
    row_owner: { field: tenant_id, equals_role_attr: tenant, exempt_roles: [admin] }
    parity_with: rest-search-invoices      # the tool may never return more than its REST twin
probes:
  session_binding: { mcp_url: http://localhost:4000/mcp/stateful, owner_role: user_a, attacker_role: user_b, tool: whoami }
```

   The full annotated example is [sandbox/roles.yaml](sandbox/roles.yaml).
3. **Annotate your OpenAPI spec (optional).** Add `x-required-role: public|user|admin` to GET operations to get automatic checks, and `x-sentinel-skip: true` to exclude routes.
4. **Run it in CI:**

```bash
./bin/audit run --policy roles.yaml --fail-on high --json > sentinel-report.json
```

   The build fails (exit `1`) on high or critical findings and errors (exit `2`) if the target is unreachable, so a dead staging server never looks green.

---

## Feature status

| Area | Feature | Status |
|---|---|---|
| Engine | `audit run` CLI, policy and OpenAPI loading, auto rules, coverage notes | ✅ Done |
| Engine | SHA-256 tool pinning, drift diff, poisoning and hygiene checks | ✅ Done |
| Engine | Concurrent, rate-limited role matrix with structural leak detection | ✅ Done |
| Engine | Scoring, OWASP summary, terminal tables, JSON output, SQLite history, CI exit codes | ✅ Done |
| Sandbox | REST + MCP server, `/debug` controls, smoke test | ✅ Done |
| Docs | README, requirements, rewritten spec, phase plan; tests for previously untested packages | ✅ Done |
| Engine | Live per-rule streaming, destructive-tool safety, Markdown report, `audit serve` API + SSE | ✅ Done |
| Sandbox | Tenants, MCP tools that call the REST API, 8 misconfigurations (4 identity-hop), hop trace, local OAuth, stateful MCP | ✅ Done |
| Engine | Row ownership, REST ↔ MCP parity, session-binding and audience probes, evidence in reports | ✅ Done |
| Proof | CVE-2026-52869 caught on the unmodified official Python SDK | ✅ Done |
| Dashboard | Live matrix, Identity Hop view, evidence panel, demo controls, history, export | ✅ Done |
| Demo | One-command start and preflight, 3-minute script, recorded backup video, slides | ✅ Done |

---

## Repository structure

```
mcp-sentinel/
├── README.md              ← you are here
├── Claude.md              rules for AI-assisted development in this repo
├── docs/
│   ├── REQUIREMENTS.md    features, requirements, tech stack, file-by-file logic map
│   ├── SPEC.md            architecture, data models, API contract, demo scenarios
│   ├── PLAN.md            phase-by-phase execution plan and status
│   ├── DEMO.md            the 3-minute demo script
│   └── images/            screenshots from real runs
├── engine/                Go CLI + local API (audit serve), SQLite → engine/README.md
│   ├── cmd/audit/         CLI entry point
│   └── internal/          policy, openapi, mcp, pin, planner, matrix,
│                          inspector, remediate, report, scan, store, model
├── sandbox/               deliberately vulnerable demo target      → sandbox/README.md
│   ├── src/               Express REST API, MCP server, toggles, /debug
│   ├── openapi.yaml       REST surface description
│   └── roles.yaml         the test policy used in the demo
├── dashboard/             Next.js Control Room                     → dashboard/README.md
├── fixtures/py-sdk-session/  CVE-2026-52869 on the official Python SDK → its README
└── scripts/               demo.sh (start / check / stop), record-demo.mjs (backup video)
```

Every file and the logic it holds is listed in [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md#repository-structure-and-file--logic-map).

---

## How it compares

MCP Sentinel **complements** these tools; it doesn't replace them.

| Tool | Focus | Calls tools as different users? | Row-level tenant checks? | Offline / deterministic |
|---|---|---|---|---|
| Snyk Agent Scan, Cisco mcp-scanner | Tool descriptions: poisoning, prompt injection | No | No | Partly (some use LLMs) |
| mcp-authlab, authgent, MCPJam | OAuth front door: discovery, tokens, scopes | Limited | No | Yes |
| **MCP Sentinel** | Authorization **after** the token is accepted, across the REST ↔ MCP hop | **Yes, every rule × every role** | **Yes** | **Yes** |

A good setup uses a tool scanner for descriptions, an OAuth tester for the front door, and MCP Sentinel for what happens after.

---

## Limitations

We'd rather be honest than oversell:

- **Policies are hand-written.** Sentinel checks what you tell it to expect; it doesn't guess your access rules.
- **You need test identities** in each role and tenant you want to check.
- **Only Streamable HTTP MCP servers** are supported; `stdio` transport isn't.
- **Score weights are a heuristic** for prioritising, not an industry standard.
- **OWASP MCP Top 10 is still a draft (v0.1).** IDs used: MCP01 token mismanagement, MCP02 scope creep, MCP03 tool poisoning, MCP07 authN/Z, MCP10 context over-sharing.
- **It tests what it can reach.** Rules and auto rules cover listed endpoints and tools; everything else is reported as a coverage note, not as a pass.
- **The sandbox is a reproduction.** The official-SDK CVE fixture is how we show results on unmodified real code; it covers the session-binding check only.

---

## Roadmap

| Phase | Goal | Status |
|---|---|---|
| 0. Foundations | v1 sandbox + CLI engine | ✅ |
| 1. Docs and test baseline | This README, requirements, spec, plan; tests for untested packages | ✅ |
| 2. Engine platform | Streaming, safety gating, Markdown report, `audit serve` API + SSE | ✅ |
| 3. Sandbox v2 | Multi-tenant data, MCP-to-REST wrapper, identity misconfigurations | ✅ |
| 4. Identity checks | Row ownership, parity, session and audience probes | ✅ |
| 5. Real-world proof | Official Python SDK CVE fixture (1.27.1 vs 1.27.2) | ✅ |
| 6. Dashboard | Control Room with Identity Hop view | ✅ |
| 7. Demo and submission | Script, slides, video | ✅ |

After the hackathon: stdio transport, policy generation from OpenAPI, a GitHub Action, and in-dashboard policy editing. Details are in [docs/PLAN.md](docs/PLAN.md).

---

## Team

| Name | Role | GitHub | Owns |
|---|---|---|---|
| **Abir Panda** | Solo developer, team lead | [@AbirpandA](https://github.com/AbirpandA) | Research, sandbox, engine, dashboard, pitch |

- **Live URL:** none. MCP Sentinel runs only on `localhost` by design (it's an offline security tool).
- **Demo video:** recorded locally with `scripts/record-demo.mjs`; *public link to be added.*

---

## Security note and license

⚠️ The `sandbox/` server is **insecure on purpose**. It binds to `127.0.0.1` only and uses fake, static demo tokens. Never expose it on a network or reuse its tokens.

Only run MCP Sentinel against systems you own or have permission to test. Use staging environments and test accounts.

License: *to be added.*
