# MCP Sentinel — Demo Script (3 minutes)

The live demo for judges. Every beat is checked by `scripts/demo.sh check`, so if the preflight passes, the demo will behave as written here.

---

## 30 minutes before

```bash
scripts/demo.sh stop                     # clear anything left over
scripts/demo.sh start                    # sandbox :4000, engine :8080, dashboard :3000 (fresh database)
scripts/demo.sh check                    # must end "15 passed, 0 failed"
```

`check` leaves the sandbox in vulnerable mode and restarts the engine with an empty history, ready to go. Then:

1. Open **http://localhost:3000** in a full-screen browser window at 100% zoom (125% on a small projector).
2. Open a terminal in `fixtures/py-sdk-session/` with a large font, for beat 4.
3. Turn Wi-Fi off. Nothing in the demo needs the network. (The fixture's wheels must already be fetched; `check` confirms it.)
4. Keep the backup video ready (`.demo/backup-demo.webm`, see the end of this file).

---

## The script

| Time | Do | Say |
|---|---|---|
| **0:00** | Dashboard idle screen. | "Companies are putting MCP servers in front of their APIs so AI agents can use them. That adds a hop: the agent calls the MCP server, the MCP server calls the API. In October, Mittwald lost 56 customer projects through an MCP server. Last year Asana's MCP server leaked data across about a thousand companies. In both cases the user was logged in. Authenticated isn't authorized, and identity gets lost at the hop." |
| **0:25** | Click **Run scan**. | "MCP Sentinel calls the target as every test user, once through the API and once through the MCP server, and checks every response against the policy, down to the rows. No LLM decides anything; it's all code, and it runs offline." |
| **0:40** | Point at the matrix filling in, then at the **rest-list-invoices** row (green) and **mcp-list-invoices** right below it (red). | "Same data, two doors. Through the API, Alice and Bob see only their own invoices. Through the MCP tool that wraps that same API, both cells are red." |
| **1:00** | Point at the finding panel on the right (it opens on the delegation finding). | "Here's why. Alice's agent called the tool as Alice. The backend authorized it as `svc-mcp`, the MCP server's service account. She got two Globex invoices. And every one of these calls returned **200**. A scanner that checks status codes calls this a pass." |
| **1:25** | Click Bob's red **probe-session-binding** cell. | "Sessions too: Alice opens a session, Bob replays its ID with his own valid token, and he becomes Alice." |
| **1:35** | Switch to the terminal: `./verify.sh` (about 15 s; talk while it runs). | "That's not just our test app. This is the official MCP Python SDK, unmodified. Version 1.27.1 has CVE-2026-52869. Sentinel catches it: Bob's token, Alice's session, served as Alice. On 1.27.2 the replay gets a 404 and it passes." |
| **1:55** | Back to the dashboard. Click **Trigger rug pull**, then click the **SCHEMA_DRIFT** finding. | "We also pin every tool's definition with SHA-256. Change a tool after approval and you get a field-by-field diff, including the hidden instructions that were slipped into its description." |
| **2:10** | Click **Apply fix and re-scan**. Wait for **100 A**. | "Apply the fixes and re-scan: 100 out of 100. Every finding came with the expected result, what we actually saw, and a fix you can paste. The same scan runs in CI and fails the build on a high finding." |
| **2:25** | Click **Download report** (optional), then **History**. | "Every scan is saved; here's the score going from zero to a hundred." |
| **2:35** | Back to the control room. | "What it doesn't do: it checks the policy you write, it needs one test user per role and tenant, and it supports HTTP MCP servers, not stdio. It complements tool scanners and OAuth testers; they check the front door and the tool descriptions, Sentinel checks what happens after the token is accepted. Thank you." |

**If you're short on time:** skip the History click (2:25) and the session cell (1:25). Never skip the REST-green/MCP-red moment, the hop view or the real-SDK result.

---

## If something goes wrong

| Problem | Do this |
|---|---|
| Dashboard shows "Can't reach the engine" | `scripts/demo.sh stop && scripts/demo.sh start`, reload the page. |
| "Demo controls are off" | The engine was started without `--sandbox-url`; use `scripts/demo.sh start`. |
| A scan looks wrong (e.g. already green) | The sandbox is in the wrong mode. Click **Reset to vulnerable**, then **Run scan**. |
| `verify.sh` fails or hangs | Show the result already in `fixtures/py-sdk-session/README.md` (the table) and move on. |
| The browser misbehaves | Use the CLI: `engine/bin/audit run --policy sandbox/roles.yaml -d`. It shows the same findings, hop chain and fixes. |
| Everything is broken | Play the backup video. |

---

## Likely questions

**Isn't this just integration testing?**
It's integration testing aimed at one bug class that existing tools miss: identity loss between the agent, the MCP server and the API. The REST↔MCP comparison, row ownership and the session and audience probes are specific to that hop, and the findings map to the OWASP MCP Top 10.

**How do you know which rows belong to whom?**
The policy says so: `row_owner: { field: tenant_id, equals_role_attr: tenant }`, and each test user has `attrs: { tenant: globex }`. Any returned row with a different `tenant_id` fails, even on a 200.

**Isn't the "backend authorized as svc-mcp" header something you built into your own sandbox?**
Yes, and no verdict depends on it. The delegation finding comes from comparing what the MCP tool returned with what the REST endpoint returned to the same user. The header only fills in the hop diagram. On a real system without it, the finding still fires; the diagram just shows less.

**Does it use AI anywhere?**
No. Verdicts are status-code rules, row comparisons and SHA-256 hashes. Same input, same result.

**What about false positives?**
A check only fails on concrete evidence: a status code, a field name, a row id, a session that was served. Errors never pass: an unreachable target makes the scan INCOMPLETE, not green. The real risk is a wrong policy, which is why every finding shows what was expected.

**What would it take to run it on my API?**
A `roles.yaml` with one test user per role (and per tenant), the rules you care about, and staging credentials. The README's "Using it on your own API" section shows a full example; CI is one command with an exit code.

**Why not use Snyk Agent Scan or an OAuth tester?**
Use them too. They check tool descriptions and the login flow. Neither calls your tools as different users and compares what comes back.

---

## Backup video

A captioned recording of the real dashboard going through the same beats (about 50 seconds, 1600×900, no audio needed):

```bash
scripts/demo.sh start
scripts/demo.sh check                      # clean state
(cd scripts && npm install && npm run record)   # -> .demo/backup-demo.webm
scripts/demo.sh check                      # run again: recording adds scans to the history
```

The recording drives Chrome with Playwright (`scripts/record-demo.mjs`), so it shows exactly what the product does, not a mock-up. The real-SDK beat happens in a terminal on stage, so the video shows it as a caption card with the verified result. `.demo/` is git-ignored; upload the video somewhere and link it in the README if you want it public.
