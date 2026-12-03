# MCP Sentinel Control Room

> Part of [MCP Sentinel](../README.md). Requirements: [docs/REQUIREMENTS.md](../docs/REQUIREMENTS.md) · Design: [docs/SPEC.md](../docs/SPEC.md) · Plan: [docs/PLAN.md](../docs/PLAN.md)

The web dashboard for running and explaining audits. It talks only to the local engine API (`audit serve`, default `http://localhost:8080`) over JSON and Server-Sent Events, and has no backend of its own. Everything runs offline: fonts are bundled from npm, not loaded from Google.

## Run it

```bash
# 1. the demo target
cd sandbox && npm start

# 2. the engine API, with demo controls enabled
cd engine && go build -o bin/audit ./cmd/audit
./bin/audit serve --policy ../sandbox/roles.yaml --sandbox-url http://localhost:4000

# 3. the dashboard
cd dashboard && npm install && npm run dev      # http://localhost:3000
```

Point it at another engine with `NEXT_PUBLIC_API_URL=http://localhost:9090 npm run dev`. The engine only accepts state-changing requests from its `--origin` (default `http://localhost:3000`).

## What's on screen

| Area | What it shows |
| --- | --- |
| Top bar | Target, scan status, **Run scan**, **Trigger rug pull**, **Apply fix and re-scan**, **Reset to vulnerable**, report download, print, history |
| Score | Live posture score while scanning (same formula as the engine), then the saved score; checks, failures, findings, counts per OWASP MCP category |
| Permission matrix | Rules × roles, grouped into REST endpoints, MCP tools and identity probes. Each cell shows the status code returned and what the policy expects: green passed, red failed, amber errored. Cells appear as each rule finishes |
| Findings | Worst first. Clicking a red cell opens its finding, preferring the identity explanation (delegation, session, audience) when a cell has several |
| Finding detail | **Identity at each hop** (who the request started as and who the system acted as, plus rows that belong to someone else), expected vs observed, the tool's field-by-field change for drift, and a copyable fix |
| History (`/history`) | Score per scan over time and a table of past scans; open any scan |

Printing (the Print button or the browser's print) gives a light, control-free version of the current scan for a PDF report. **Download report** gets the engine's Markdown report.

## Live updates

`lib/use-scan.ts` opens an `EventSource` on `/api/scans/{id}/stream` and feeds every event into a pure reducer (`lib/scan-state.ts`). It:
- closes the stream on `scan_finished` / `scan_failed` (otherwise the browser would reconnect and replay the scan forever) and then loads the saved result;
- reconnects on `stream_lagged`; the replay starts with `scan_started`, which resets the state cleanly.

## Code map

```
app/
├── layout.tsx          fonts (IBM Plex, bundled), global styles
├── page.tsx            control room (?scan=<id> opens a saved scan)
├── history/page.tsx    scan history and score trend
└── globals.css         colour and type tokens, print styles
components/
├── ControlRoom.tsx     page composition, demo actions, selection
├── TopBar.tsx  ScoreSummary.tsx  Matrix.tsx  FindingsList.tsx
├── FindingDetail.tsx   expected/observed, drift diff, fix
├── HopView.tsx         the Identity Hop view
├── ScoreTrend.tsx      history chart (SVG, hover + keyboard)
└── CopyButton.tsx
lib/
├── types.ts            mirror of engine/internal/model (the JSON contract)
├── api.ts              typed client for the engine API
├── scan-state.ts       pure reducer: events -> matrix state; grouping
├── score.ts            port of the engine's score and grade
├── hop.ts  select.ts  trend.ts  format.ts
└── use-scan.ts         EventSource wiring
```

## Checks

```bash
npm test            # Vitest: reducer, score, hop model, API client, selection, trend
npm run typecheck
npm run build
```

Logic lives in `lib/` as pure functions with unit tests; components stay thin.
