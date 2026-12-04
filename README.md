# MCP Sentinel

**Proves that one user's AI agent can't reach another user's (or another company's) data through your MCP server.**
Deterministic, fully offline, CI-ready.

[![CI](https://github.com/AbirpandA/mcp-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/AbirpandA/mcp-sentinel/actions/workflows/ci.yml) ![Go](https://img.shields.io/badge/engine-Go-00ADD8) ![TypeScript](https://img.shields.io/badge/sandbox%20%26%20dashboard-TypeScript-3178C6) ![Offline](https://img.shields.io/badge/runs-100%25%20offline-2ea44f) ![OWASP MCP Top 10](https://img.shields.io/badge/maps%20to-OWASP%20MCP%20Top%2010-orange) ![License](https://img.shields.io/badge/license-Apache--2.0-blue)

> **Status:** hackathon build complete. The engine with all identity-hop checks, the local API with live streaming, the demo target, the Control Room dashboard, a real-CVE proof on the official Python SDK, and demo tooling all work today.

---

## Contents

1. [The problem](#the-problem)
2. [What MCP Sentinel is](#what-mcp-sentinel-is)
3. [Features](#features)
4. [How it works](#how-it-works)
5. [Getting started](#getting-started)
6. [Usage guide](#usage-guide)
7. [Using it on your own API](#using-it-on-your-own-api)
8. [Policy reference (`roles.yaml`)](#policy-reference-rolesyaml)
9. [Results you can expect](#results-you-can-expect)
10. [Development](#development)
11. [Troubleshooting](#troubleshooting)
12. [How it compares](#how-it-compares)
13. [Limitations](#limitations)
14. [Roadmap](#roadmap)
15. [Team](#team)
16. [Security note and license](#security-note-and-license)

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

MCP Sentinel is a **local security auditor**. You tell it who your test users are and what each one is allowed to see. It then **acts as each user**, calling your REST API directly and calling the same functionality through your MCP server, and checks every response against your policy, down to the individual rows and fields.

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
- **Safe by default.** It only calls safe HTTP methods and MCP tools declared read-only, unless a rule explicitly says `unsafe: true`. It never follows redirects.
- **CI-ready.** Exit codes let you fail a build on high-severity findings.

---

## Features

### Checks

| Check | What it catches | Finding | OWASP MCP |
|---|---|---|---|
| **Role permission matrix** | Every rule run as every role, through REST and MCP: access that should be denied (BOLA/IDOR, BFLA, missing auth on a tool) or should be allowed | `AUTHZ_VIOLATION`, `POLICY_MISMATCH` | MCP02, MCP07 |
| **Structural leak detection** | Forbidden fields in any response (even inside a `403` body); how many JSON keys a denied role's response shares with an allowed one | `DATA_LEAK` | MCP07, MCP10 |
| **Row-level ownership** | Any returned row that belongs to another tenant or user, even on `200` | `CROSS_TENANT_LEAK` | MCP10 |
| **REST ↔ MCP parity** | An MCP tool that grants a role access, or rows, that the REST endpoint it wraps doesn't (confused deputy) | `DELEGATION_BYPASS` | MCP01 |
| **Session-binding probe** | A user's MCP session ID replayed with another user's token is accepted (CVE-2026-52869 class) | `SESSION_HIJACK` | MCP07 |
| **Token-audience probe** | A token issued for a different resource is accepted; missing or wrong RFC 9728 protected-resource metadata | `TOKEN_AUDIENCE` | MCP01 |
| **Tool pinning and drift** | SHA-256 of each tool's name, description, input schema and annotations; a field-by-field diff when a tool changes after approval | `SCHEMA_DRIFT` | MCP03 |
| **Tool poisoning and hygiene** | Instruction-like text hidden in tool metadata; state-changing tools without `destructiveHint`; tools the policy doesn't declare | `TOOL_POISONING`, `HYGIENE` | MCP02, MCP03 |
| **Coverage** | Endpoints and tools no rule covers (reported as notes, never as passes) | `COVERAGE` | — |

### Everything else

| Area | What you get |
|---|---|
| **Findings** | Every finding has `id`, `severity`, `owasp_mcp_id`, `expected`, `observed` and a copyable `remediation_snippet`; identity findings add `evidence` (leaked row ids, identity at each hop). IDs are stable across scans |
| **Scoring and CI** | 0–100 posture score with a grade, counts per OWASP category, exit codes `0` / `1` / `2` with a configurable `--fail-on` threshold |
| **Reports** | Terminal tables, `--details`, `--json`, Markdown audit report, PDF via the dashboard's print view |
| **History** | Every scan, finding, matrix cell and tool baseline saved in a local SQLite file |
| **Local API** | `audit serve`: start scans, stream results live over Server-Sent Events, browse history, download reports, drive the demo target. Loopback-only, rejects other web origins |
| **Dashboard** | The Control Room: live permission matrix, score, findings, the **Identity Hop view**, drift diffs, copyable fixes, demo buttons, scan history with a score trend, report export |
| **Demo target** | A deliberately vulnerable multi-tenant REST API + MCP server with **8 switchable misconfigurations**, a hop trace, a local OAuth issuer and a stateful MCP endpoint |
| **Real-code proof** | A fixture on the **unmodified official Python MCP SDK**: Sentinel flags 1.27.1 (CVE-2026-52869) and passes 1.27.2 |
| **Demo tooling** | `scripts/demo.sh start / check / stop` (15-check preflight) and a recorded, captioned backup video |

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

| Component | Folder | Language | What it does |
|---|---|---|---|
| **Engine** | [`engine/`](engine/README.md) | Go | Runs scans, decides verdicts, stores results. CLI (`audit run`) and local API (`audit serve`) |
| **Dashboard** | [`dashboard/`](dashboard/README.md) | Next.js, TypeScript | The Control Room. Talks only to the engine API |
| **Sandbox** | [`sandbox/`](sandbox/README.md) | Node.js, TypeScript | The deliberately vulnerable demo target |
| **CVE fixture** | [`fixtures/py-sdk-session/`](fixtures/py-sdk-session/README.md) | Python | The official SDK, 1.27.1 vs 1.27.2 |
| **Scripts** | `scripts/` | Bash, Node.js | Demo start / preflight / stop, backup video recorder |

### What happens during a scan

1. **Load the policy.** `roles.yaml` lists the test roles and their credentials, and rules saying which role should be allowed or denied for each resource. The OpenAPI spec is read too.
2. **List and pin MCP tools.** The engine calls `tools/list`, hashes each tool's canonical definition with SHA-256, and compares it with the baseline in SQLite. The first scan creates the baseline.
3. **Plan the checks.** Explicit rules come first. Extra `auto-*` rules are generated for GET operations with `x-required-role` and example parameters. Unsafe HTTP methods and MCP tools not declared read-only run only with `unsafe: true`. Anything not covered becomes an informational note.
4. **Run concurrently.** A bounded, rate-limited worker pool runs every rule as every role, with one MCP session per role and explicit timeouts. Redirects are never followed. Each rule's results stream out as soon as it finishes.
5. **Decide verdicts with code.** `allow` means a 2xx status; `deny` means 401, 403 or 404; anything else, or a transport error, is `ERROR`, never a pass. Then:
   - **Structural checks** look for forbidden fields.
   - **Row-ownership checks** compare every returned row's owner with the caller.
   - **Parity checks** compare each MCP tool with its REST twin.
6. **Run the identity probes.** Session binding and token audience, if the policy configures them.
7. **Score and report.** The score starts at 100, and each affected rule or tool subtracts once at its worst severity: critical 20, high 10, medium 5, low 2. Results are saved to SQLite and printed, or streamed live over SSE with `audit serve`.

### What a finding looks like

```json
{
  "id": "DELEGATION-mcp-list-invoices-requires-auth-user_b",
  "severity": "critical",
  "owasp_mcp_id": "MCP01",
  "category": "DELEGATION_BYPASS",
  "title": "mcp:list_invoices grants user_b more than GET /api/invoices does",
  "resource": "mcp:list_invoices",
  "role": "user_b",
  "rule_id": "mcp-list-invoices-requires-auth",
  "expected": "mcp:list_invoices returns nothing GET /api/invoices would not return to user_b (parity_with: rest-list-invoices)",
  "observed": "mcp:list_invoices returned 3 rows that GET /api/invoices did not return to user_b: inv-1001, inv-1002, inv-3001; backend reports it authorized the MCP call as \"svc-mcp\"",
  "remediation_snippet": "// MCP tool \"list_invoices\" must act *as the caller* when it calls GET /api/invoices ...",
  "evidence": {
    "rows_foreign": ["inv-1001", "inv-1002", "inv-3001"],
    "hop": [{ "hop": "agent → mcp", "identity": "user_b" }, { "hop": "backend authorized as", "identity": "svc-mcp" }]
  }
}
```

*(Real engine output against the sandbox; the remediation snippet is shortened here. The hop identities are display evidence reported by the target; no verdict depends on them.)*

---

## Getting started

There are two ways to run it. Both start the same three services, on `127.0.0.1` only.

| | You need | Start the demo | Stop |
|---|---|---|---|
| **Docker** | Docker (Desktop) | `make up` | `make down` |
| **Local** | Go 1.26+, Node.js 20.9+ | `make setup` once, then `make demo` | `make demo-stop` |

Either way, open **http://localhost:3000** and press **Run scan**. Run `make` on its own to list every command.

### With Docker (nothing else to install)

```bash
git clone https://github.com/AbirpandA/mcp-sentinel.git
cd mcp-sentinel
make up            # builds and starts: demo target :4000, engine API :8080, dashboard :3000
make docker-scan   # optional: one CLI scan of the demo target, printed in the terminal
make logs          # follow the logs
make down          # stop everything
```

The first `make up` downloads the base images and builds three images (a few minutes); after that it starts in seconds and works offline. `compose.yaml` runs the engine in the demo target's network namespace, so the demo policy works unchanged.

**The engine is separate from the demo.** To scan your own API with just the engine image:

```bash
make engine-image                                  # builds mcp-sentinel/engine
make audit POLICY=path/to/your/roles.yaml          # scans the URLs in your policy; exit code kept for CI
# or directly:
docker run --rm --network host -v "$PWD/security:/policy:ro" mcp-sentinel/engine run --policy /policy/roles.yaml
```

`--network host` lets the container reach `localhost` URLs in your policy; for a remote staging URL it isn't needed.

### Locally (Go and Node installed)

| Tool | Version | Needed for | Check |
|---|---|---|---|
| Go | 1.26+ | engine | `go version` |
| Node.js + npm | 20.9+ | demo target, dashboard, scripts | `node --version` |
| Python | 3.10+ (3.13 used) | only the CVE fixture | `python3.13 --version` |
| make, curl, python3 | any | `make` targets, `scripts/demo.sh` | — |

```bash
git clone https://github.com/AbirpandA/mcp-sentinel.git
cd mcp-sentinel
make setup         # installs npm dependencies, builds the engine
make demo          # starts all three in the background and runs a 15-check preflight
                   # open http://localhost:3000 and press Run scan
make scan-details  # optional: a CLI scan with expected / observed / evidence / fix
make demo-stop     # stop everything
```

Logs, PIDs and the local scan database go to `.demo/` (git-ignored). macOS or Linux. After setup, nothing needs the internet.

### Common commands

| Command | What it does |
|---|---|
| `make test` | Every module's checks (the same as CI) |
| `make scan` / `make scan-details` | One CLI scan of `POLICY` (default `sandbox/roles.yaml`); add flags with `ARGS="--json"` |
| `make serve` | The engine API on :8080, in the foreground |
| `make sandbox` / `make sandbox-patched` | The demo target, vulnerable or fixed, in the foreground |
| `make dashboard` | The dashboard dev server, in the foreground |
| `make fixture` | Real-SDK proof: `mcp==1.27.1` must fail, `1.27.2` must pass |
| `make video` | Record the captioned backup demo video |
| `make clean` | Remove build output |

### Step by step, without make

**1. Start the demo target** (or skip this and point Sentinel at your own staging API):

```bash
cd sandbox
npm run build
npm start                 # vulnerable mode on http://localhost:4000
```

**2. Build the engine and run a scan:**

```bash
cd engine
go build -o bin/audit ./cmd/audit
./bin/audit run --policy ../sandbox/roles.yaml        # prints the matrix, findings and score
```

**3. Start the local API** (for the dashboard and scripting):

```bash
./bin/audit serve --policy ../sandbox/roles.yaml --sandbox-url http://localhost:4000
```

**4. Start the dashboard:**

```bash
cd dashboard
npm run dev               # http://localhost:3000   (production: npm run build && npm start)
```

---

## Usage guide

### 1. Run a scan from the command line

```bash
./bin/audit run --policy roles.yaml                     # tables + score
./bin/audit run --policy roles.yaml -d                  # + expected / observed / evidence / fix per finding
./bin/audit run --policy roles.yaml --json > scan.json  # full result for tooling
./bin/audit run --policy roles.yaml --show-info         # also list coverage notes
./bin/audit run --policy roles.yaml --no-mcp            # REST rules only
./bin/audit run --openapi spec.yaml --mcp http://localhost:4000 --policy roles.yaml   # override targets
```

| Flag | Default | Purpose |
|---|---|---|
| `--policy` | `roles.yaml` | Policy file |
| `--openapi` | policy `target.openapi` | OpenAPI spec (enables auto rules and coverage notes) |
| `--base-url` | policy `target.base_url` | REST base URL |
| `--mcp` | policy `target.mcp_url` | MCP endpoint, or an origin (`/mcp` is appended) |
| `--no-mcp` | off | Skip MCP inspection, MCP rules and probes |
| `--repin` | off | Accept the current MCP manifest as the new baseline |
| `--db` | `sentinel.db` | SQLite file for scans, findings, cells and baselines |
| `--concurrency` | `8` | Max checks in flight |
| `--rps` | `50` | Max checks started per second (`0` = unlimited) |
| `--timeout` | `5s` | Per-request deadline |
| `--fail-on` | `high` | Exit 1 if any finding is at or above this severity (`critical`, `high`, `medium`, `low`, `info`, `none`) |
| `-d`, `--details` | off | Print expected, observed, evidence and fix for each finding |
| `--json` | off | Print the full `ScanResult` as JSON |
| `--show-info` | off | Include informational coverage notes in the table |
| `--no-color` | off | Disable ANSI colours (also off when not a terminal or `NO_COLOR` is set) |
| `--log-level` | `warn` | `debug`, `info`, `warn`, `error` |

`audit completion bash|zsh|fish` prints shell completion.

### 2. Read the results

- **Permission matrix:** one row per rule, one column per role. Each cell shows the expected outcome and the observed status: `✔ allow/200` passed, `✘ deny /200` failed (should have been denied), `!` errored.
- **Findings:** worst first. With `-d`, each shows what was expected, what was observed, any foreign rows and the identity hop, and a fix.
- **MCP manifest:** each tool's hash and status: `PINNED` (baseline created now), `MATCH`, `DRIFT`, `NEW`, `REMOVED`.
- **Score and grade:**

| Score | ≥ 90 | ≥ 80 | ≥ 70 | ≥ 50 | < 50 |
|---|---|---|---|---|---|
| Grade | A | B | C | D | F |

- **Exit codes:**

| Code | Meaning |
|---|---|
| `0` | Clean, or nothing at or above `--fail-on` |
| `1` | At least one finding at or above `--fail-on` (default `high`) |
| `2` | The scan couldn't finish: unreachable target or errored checks. The grade is `INCOMPLETE`, never a score |

### 3. Approve tool changes (re-pin)

The first scan against an MCP URL pins every tool's SHA-256. A changed tool reports `SCHEMA_DRIFT` with a field-by-field diff on every scan until it's restored or you accept it:

```bash
./bin/audit run --policy roles.yaml --repin     # accept the current manifest as the new baseline
```

Baselines are stored per MCP URL in the `--db` file. From the API, start a scan with `{"repin": true}`.

### 4. Run the local API

```bash
./bin/audit serve --policy roles.yaml                                     # http://127.0.0.1:8080
./bin/audit serve --policy ../sandbox/roles.yaml --sandbox-url http://localhost:4000   # + demo controls
```

It accepts the same scan flags as `run` (`--policy`, `--openapi`, `--base-url`, `--mcp`, `--no-mcp`, `--concurrency`, `--rps`, `--timeout`, `--db`), plus:

| Flag | Default | Purpose |
|---|---|---|
| `--addr` | `127.0.0.1:8080` | Listen address; only loopback addresses are accepted |
| `--origin` | `http://localhost:3000` | The dashboard origin allowed by CORS |
| `--sandbox-url` | none | Enables the allowlisted `/api/demo/*` controls for the demo target |
| `--log-level` | `info` | `debug`, `info`, `warn`, `error` |

| Endpoint | What it does |
|---|---|
| `GET /api/health` | `{ok, scan_running, scan_id}` |
| `POST /api/scans` | Start a scan (optional body `{"repin": true}`); `202 {id}`, or `409` with the running scan's id |
| `GET /api/scans?limit=50` | History: the running scan first, then newest first, with score, grade and counts per severity |
| `GET /api/scans/{id}` | Full saved result (`409` while running, `404` if unknown) |
| `GET /api/scans/{id}/stream` | Server-Sent Events: `scan_started`, `tools_listed`, `cell`, `finding`, `scan_finished` (or `scan_failed`); a finished scan is replayed from the database |
| `GET /api/scans/{id}/report.md` | Markdown audit report download |
| `GET /api/tools` | Tool hashes and statuses from the latest scan |
| `POST /api/demo/rug-pull`, `/restore`, `/patch`, `/vulnerable`; `GET /api/demo/state` | Demo target controls (only with `--sandbox-url`) |

```bash
ID=$(curl -s -XPOST localhost:8080/api/scans | jq -r .id)     # start a scan
curl -N localhost:8080/api/scans/$ID/stream                   # watch it live
curl -s localhost:8080/api/scans/$ID/report.md -o report.md   # Markdown report
```

**Security:** the API binds to loopback only and returns `403` to state-changing requests from any web origin other than `--origin`, so a website open in your browser can't drive it. Full contract: [docs/SPEC.md §5](docs/SPEC.md#5-engine-api-contract-audit-serve-implemented-in-phase-2).

### 5. Use the dashboard

With the API running, open http://localhost:3000 (point it at another engine with `NEXT_PUBLIC_API_URL`).

1. **Run scan.** The permission matrix fills in as each check finishes, grouped into REST endpoints, MCP tools and identity probes. The score updates live.
2. **Read a finding.** The panel opens on the strongest identity finding. It shows:
   - the **Identity Hop view** (who the call started as, who the backend acted as, and rows that belong to someone else);
   - expected vs. observed;
   - a drift diff for changed tools;
   - a **Copy fix** button.
3. **Click any red cell** to open the finding behind it.
4. **Demo buttons** (demo target only): **Trigger rug pull**, **Apply fix and re-scan**, **Reset to vulnerable**.
5. **Download report** (Markdown) or **Print** (a light, control-free page for PDF).
6. **History** shows the score per scan and every past scan; **Open** reloads any of them (`/?scan=<id>`).

More: [dashboard/README.md](dashboard/README.md).

### 6. Use the demo target (sandbox)

```bash
cd sandbox
npm start                                   # vulnerable mode
npm run start:patched                       # every misconfiguration fixed
SANDBOX_MODE=patched VULN_CROSS_TENANT_SEARCH=1 npm start   # one misconfiguration on
npm run smoke                               # 78 checks across both modes
```

Switch at runtime without restarting:

```bash
curl -s -XPOST localhost:4000/debug/mode    -H 'content-type: application/json' -d '{"mode":"patched"}'
curl -s -XPOST localhost:4000/debug/toggles -H 'content-type: application/json' -d '{"confusedDeputy":true}'
curl -s -XPOST localhost:4000/debug/rug-pull        # tamper with get_invoice
curl -s localhost:4000/debug/trace?limit=5          # recent MCP → backend hops
```

The 8 misconfigurations:
1. `mcpMissingAuth`
2. `bolaInvoice`
3. `bflaAdmin`
4. `rugPull`
5. `confusedDeputy`
6. `crossTenantSearch`
7. `sessionUnbound`
8. `audienceUnchecked`

Tenants, identities and endpoints are in [sandbox/README.md](sandbox/README.md).

### 7. Reproduce the real CVE on the official SDK

```bash
cd fixtures/py-sdk-session
./fetch-wheels.sh     # once, needs network: both SDK versions into ./wheels
./verify.sh           # offline: mcp==1.27.1 → SESSION_HIJACK (exit 1), mcp==1.27.2 → passes (exit 0)
```

Details and the SDK diff: [fixtures/py-sdk-session/README.md](fixtures/py-sdk-session/README.md).

### 8. Run the demo

```bash
scripts/demo.sh start && scripts/demo.sh check     # start everything, verify every beat, reset
(cd scripts && npm install && npm run record)      # optional: captioned backup video → .demo/backup-demo.webm
scripts/demo.sh check                              # recording adds scans; reset again before going live
```

The demo flow:
1. Run scan.
2. Point out the REST row (green) and its MCP twin (red).
3. Show the Identity Hop finding.
4. Show the session hijack.
5. Show the real-SDK result (`verify.sh`).
6. Trigger a rug pull.
7. Apply fix and re-scan → 100.
8. Show History.

---

## Using it on your own API

1. **Create test identities:** one per role, and per tenant if you're multi-tenant (for example an admin, two users in company A, one in company B). Use a staging environment, never production data.
2. **Write `roles.yaml`:** where the target is, how each role authenticates, and what each should be allowed to do. Start from [sandbox/roles.yaml](sandbox/roles.yaml); every field is in the [policy reference](#policy-reference-rolesyaml) below.
3. **Pair each MCP tool with the REST endpoint it wraps** using `parity_with`, and add `row_owner` to list and search rules. That's what catches identity loss at the hop.
4. **Optionally annotate your OpenAPI spec:**
   - `x-required-role: public|user|admin` on GET operations for automatic checks;
   - `x-sentinel-skip: true` to exclude routes.
5. **Run it once by hand,** read the findings with `-d`, and fix either the code or the policy.
6. **Add it to CI** so the problem can't come back:

```yaml
# .github/workflows/sentinel.yml (example: start your staging target first)
jobs:
  sentinel:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with: { go-version: "1.26" }
      - run: git clone --depth 1 https://github.com/AbirpandA/mcp-sentinel /tmp/sentinel && (cd /tmp/sentinel/engine && go build -o /usr/local/bin/audit ./cmd/audit)
      - run: audit run --policy security/roles.yaml --fail-on high --json > sentinel.json
        env: { ADMIN_TOKEN: "${{ secrets.STAGING_ADMIN_TOKEN }}" }   # read via auth.token_env
      - uses: actions/upload-artifact@v4
        if: always()
        with: { name: sentinel-report, path: sentinel.json }
```

Exit `1` fails the build on high or critical findings; exit `2` fails it if the target is unreachable, so a dead staging server never looks green.

---

## Policy reference (`roles.yaml`)

A complete, annotated example is [sandbox/roles.yaml](sandbox/roles.yaml). Unknown roles, missing path parameters, bad severities, broken parity links and incomplete probe blocks are rejected when the policy loads, with the rule named.

### `target`

| Field | Required | Meaning |
|---|---|---|
| `base_url` | yes (or `--base-url`) | REST base URL |
| `mcp_url` | for MCP checks | Streamable HTTP MCP endpoint |
| `openapi` | no | OpenAPI file, relative to the policy file |
| `oauth.token_url`, `oauth.resource`, `oauth.foreign_resource`, `oauth.client_role` | for the audience probe | Where to mint tokens, this server's resource identifier, another resource to mint a foreign token for, and the role that mints them |
| `oauth.tool` | no | Tool to call with each token, for servers whose `tools/list` needs no auth |

### `roles` (in column order)

| Field | Meaning |
|---|---|
| `auth.type` | `bearer` (with `token` or `token_env`), `header` (with `header` and `value`), or `none` |
| `level` | `anonymous`, `user` or `admin`. Defaults: `none` auth → anonymous, a role named `admin` → admin, else user. Used for auto rules and fix wording |
| `attrs` | Facts used by row ownership, e.g. `{ tenant: globex, user_id: u-bob }` |
| `description` | Free text |

### `rules`

| Field | Meaning |
|---|---|
| `id` | Unique rule id (appears in finding ids) |
| `resource` | `{ kind: rest, method, path }` (path params as `{name}`) or `{ kind: mcp_tool, name, arguments }` |
| `params` | Values for the path's `{name}` parameters |
| `expect` | Per role: `allow` (2xx) or `deny` (401/403/404) |
| `forbidden_fields` | Keys that must never appear in a denied role's response, even in an error body |
| `forbidden_fields_all_roles` | Keys no role may receive |
| `row_owner` | `{ field, equals_role_attr, exempt_roles }`: every returned object carrying `field` must equal the caller's attribute; exempt roles (e.g. a platform admin) may see all |
| `parity_with` | MCP rules only: the REST rule this tool wraps; the tool may never return more |
| `severity` | `critical`, `high`, `medium` (default), `low`, `info` |
| `owasp_mcp_id` | OWASP MCP category (default `MCP07`) |
| `remediation_hint` | Prepended to the generated fix |
| `title` | Human-readable name (default: the resource) |
| `unsafe` | Required to call non-GET/HEAD/OPTIONS methods or MCP tools not declared `readOnlyHint: true` |

### `mcp`

| Field | Meaning |
|---|---|
| `pin_with_role` | Role used for `tools/list` and pinning (default: the first role) |
| `pinned_tools` | Tools the server may advertise; others raise a hygiene finding |
| `drift.severity`, `drift.owasp_mcp_id` | Severity and category of `SCHEMA_DRIFT` (defaults `critical`, `MCP03`) |
| `hygiene.destructive_tools_require_hint` | Flag state-changing tools without `destructiveHint` |
| `hygiene.flag_description_patterns` | Regular expressions that mark poisoning in tool metadata (sensible defaults if empty) |

### `probes`

| Field | Meaning |
|---|---|
| `session_binding.owner_role`, `.attacker_role` | Two different authenticated roles |
| `session_binding.tool`, `.arguments` | A read-only tool the owner may call (e.g. `whoami`) |
| `session_binding.mcp_url` | The stateful MCP endpoint (default: the scan's MCP URL) |

---

## Results you can expect

### Against the demo target

**Vulnerable mode:** 20 findings, score **0/100 (F)**, exit code `1`. The identity-hop rows:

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

The full finding set:
- `DELEGATION_BYPASS` ×2, `CROSS_TENANT_LEAK` ×6, `SESSION_HIJACK` and `TOKEN_AUDIENCE`;
- BOLA (REST and MCP), BFLA, and missing auth on an MCP tool.

Turning on **one** misconfiguration at a time from patched mode produces only that misconfiguration's findings.

- **After a rug pull:** `SCHEMA_DRIFT` (with a field-by-field diff) and `TOOL_POISONING` are added. The tool now declares itself non-read-only, so Sentinel stops calling it.
- **Patched mode:** every cell green, tool hashes `MATCH`, **100/100 (A)**, exit code `0`. A full scan takes about 1.1 seconds for 60 checks.

### On real code: the official Python MCP SDK

```
mcp==1.27.1   probe-session-binding  ✔ allow/200  ✘ deny /200
              CRITICAL SESSION-HIJACK-bob  bob can use alice's MCP session
                observed: bob's credentials plus alice's Mcp-Session-Id were accepted (status 200); whoami returned identity "u-alice"
                hop: session created by: alice → request authenticated as: bob → served as: u-alice
mcp==1.27.2   probe-session-binding  ✔ allow/200  ✔ deny /404       POSTURE SCORE 100/100 (A)
```

### The dashboard

**Vulnerable:** the matrix fills in live; the REST invoice list is green while its MCP twin is red. The **Identity Hop view** shows Alice's agent call reaching the backend as the `svc-mcp` service account, with the two Globex invoices she received.

![Control Room, vulnerable scan](docs/images/control-room-vulnerable.png)

**After "Apply fix and re-scan":** every check passes, 100/100.

![Control Room, patched scan](docs/images/control-room-patched.png)

**History:** score per scan and past scans; any scan can be reopened.

![Scan history](docs/images/history.png)

---

## Development

### Repository structure

```
mcp-sentinel/
├── README.md                   you are here
├── LICENSE                     Apache-2.0
├── CLAUDE.md                   rules for AI-assisted development (commands, invariants, commit rules)
├── docs/
│   ├── SPEC.md                 architecture, data models, API contract, check algorithms
│   ├── REQUIREMENTS.md         requirement IDs, acceptance criteria, tech stack, file-by-file logic map
│   ├── PLAN.md                 phase-by-phase plan and status
│   └── images/                 screenshots from real runs
├── engine/                     Go: CLI + local API + SQLite            → engine/README.md
│   ├── cmd/audit/              entry point: run, serve
│   └── internal/               api, inspector, matrix, mcp, model, openapi, pin,
│                               planner, policy, probes, remediate, report, scan, store
├── dashboard/                  Next.js Control Room                    → dashboard/README.md
│   ├── app/  components/       pages and UI
│   └── lib/                    pure logic with Vitest tests
├── sandbox/                    deliberately vulnerable demo target     → sandbox/README.md
│   ├── src/                    REST API, MCP server, toggles, OAuth, sessions, trace
│   ├── openapi.yaml  roles.yaml
│   └── scripts/smoke.mjs       78-check self-test
├── contract/                   engine ↔ dashboard JSON fixtures, checked by tests on both sides
├── fixtures/py-sdk-session/    CVE-2026-52869 on the official Python SDK → its README
├── scripts/                    demo.sh (start / check / stop), record-demo.mjs
├── Makefile                    one-word commands (`make` lists them)
└── compose.yaml                the Docker demo stack; each component has its own Dockerfile
```

Every file and the logic it holds: [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md#6-repository-structure-and-file--logic-map).

### Checks to run before committing

`make test` runs all of them. CI (`.github/workflows/ci.yml`) runs the same checks on every push and pull request, in five jobs: engine, sandbox, dashboard, the real-SDK fixture, and the Docker demo stack (built, started and scanned).

```bash
cd engine    && go vet ./... && go test -count=1 -race ./... && go build ./...
cd sandbox   && npm run build && npm run smoke
cd dashboard && npm test && npm run typecheck && npm run build
fixtures/py-sdk-session/verify.sh            # after fetch-wheels.sh
scripts/demo.sh check                        # everything end to end
```

`-count=1` matters: some engine tests read `sandbox/` files, and Go's test cache doesn't notice when those change.

### Conventions

- **Test-driven.** Write the failing test first, then the code; commit both together once green.
  - **Engine:** Go table tests with `httptest` fakes and golden files.
  - **Sandbox:** vulnerable-vs-patched smoke assertions.
  - **Dashboard:** Vitest for the pure logic in `lib/`.
- **Atomic commits** with Conventional Commit prefixes (`feat(scope):`, `fix:`, `test:`, `docs:`). No follow-up "fix" commits, no co-author trailers.
- **Invariants:**
  - offline only;
  - no LLM decides a verdict;
  - the engine and dashboard share only the JSON/SSE contract (`engine/internal/model` ↔ `dashboard/lib/types.ts`), pinned by `contract/*.json` and tested from both sides;
  - every finding has the six required fields.

---

## Troubleshooting

| Problem | Fix |
|---|---|
| Dashboard says "Can't reach the engine" | Start `audit serve` (or `scripts/demo.sh start`); check `NEXT_PUBLIC_API_URL` if you changed the port |
| "Demo controls are off" | Start the engine with `--sandbox-url http://localhost:4000` |
| `port … is already in use` from `scripts/demo.sh` | `scripts/demo.sh stop`; if it persists, another program owns the port (`lsof -iTCP:8080 -sTCP:LISTEN`) |
| Grade `INCOMPLETE`, exit `2` | The target was unreachable or a check errored; the `ERRORS` section says which. Fix the target or the URL |
| A tool stays `DRIFT` after a change you meant | Accept it with `--repin` (or `POST /api/scans {"repin": true}`) |
| A rule is skipped with "not declared read-only" | The tool may change state. Annotate it `readOnlyHint: true`, or add `unsafe: true` to the rule for a test environment |
| `verify.sh` says "no ./wheels" | Run `fixtures/py-sdk-session/fetch-wheels.sh` once with network |
| The demo target looks already fixed | `curl -XPOST localhost:4000/debug/mode -H 'content-type: application/json' -d '{"mode":"vulnerable"}'`, or **Reset to vulnerable** in the dashboard |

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

- **Policies are hand-written.** Sentinel checks what you tell it to expect; it doesn't guess your access rules.
- **You need test identities** in each role and tenant you want to check.
- **Only Streamable HTTP MCP servers** are supported; `stdio` transport isn't.
- **Score weights are a heuristic** for prioritising, not an industry standard.
- **OWASP MCP Top 10 is still a draft (v0.1).** IDs used: MCP01 token mismanagement, MCP02 scope creep, MCP03 tool poisoning, MCP07 authN/Z, MCP10 context over-sharing.
- **It tests what it can reach.** Rules and auto rules cover listed endpoints and tools; everything else is a coverage note, not a pass.
- **The real-SDK proof covers session binding only.** The other checks are demonstrated on the demo target.

---

## Roadmap

All eight planned phases are done (details in [docs/PLAN.md](docs/PLAN.md)). Next:

- **stdio transport:** MCP servers that run locally rather than over HTTP.
- **Policy generation from OpenAPI:** a starting `roles.yaml` drafted from your spec.
- **A ready-made GitHub Action.**
- **Read-only policy and tool-manifest pages** in the dashboard.

---

## Team

| Name | Role | GitHub | Owns |
|---|---|---|---|
| **Abir Panda** | Solo developer, team lead | [@AbirpandA](https://github.com/AbirpandA) | Research, sandbox, engine, dashboard, pitch |

- **Live URL:** none. MCP Sentinel runs only on `localhost` by design (it's an offline security tool).
- **Demo video:** recorded with `scripts/record-demo.mjs`; *public link to be added.*

---

## Security note and license

⚠️ The `sandbox/` server and the CVE fixture are **insecure on purpose**. They bind to `127.0.0.1` only and use fake, static demo tokens. Never expose them on a network or reuse their tokens.

Only run MCP Sentinel against systems you own or have permission to test. Use staging environments and test accounts.

Licensed under the [Apache License 2.0](LICENSE).
