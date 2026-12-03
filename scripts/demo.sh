#!/usr/bin/env bash
# MCP Sentinel demo helper. Everything runs on localhost, offline.
#
#   scripts/demo.sh start   build if needed, start sandbox :4000, engine :8080, dashboard :3000
#   scripts/demo.sh check   dry-run every demo beat against the running services, then reset
#   scripts/demo.sh stop    stop everything started by `start`
#
# Run `check` before going on stage. It leaves the sandbox in vulnerable mode
# with a clean manifest baseline, ready for the live demo.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
RUN="$ROOT/.demo"                       # pids, logs and the demo database (git-ignored)
API=http://localhost:8080
mkdir -p "$RUN"

pass=0; fail=0
ok()   { echo "  PASS  $*"; pass=$((pass+1)); }
bad()  { echo "  FAIL  $*"; fail=$((fail+1)); }
need() { command -v "$1" >/dev/null || { echo "missing: $1" >&2; exit 2; }; }
up()   { curl -s -o /dev/null --max-time 2 "$1"; }
wait_for() { for _ in $(seq 1 100); do up "$1" && return 0; sleep 0.2; done; return 1; }
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }

start() {
  need go; need node; need npm; need curl; need python3
  echo "Building..."
  (cd "$ROOT/engine" && go build -o bin/audit ./cmd/audit) || exit 1
  [ -f "$ROOT/sandbox/dist/index.js" ] || (cd "$ROOT/sandbox" && npm run build >/dev/null) || exit 1
  [ -d "$ROOT/dashboard/.next" ] || (cd "$ROOT/dashboard" && npm run build >/dev/null) || exit 1
  rm -f "$RUN"/demo.db*                 # fresh baseline and history for each demo
  echo "Starting..."
  (cd "$ROOT/sandbox" && nohup node dist/index.js >"$RUN/sandbox.log" 2>&1 & echo $! >"$RUN/sandbox.pid")
  wait_for http://localhost:4000/health || { echo "sandbox didn't start; see $RUN/sandbox.log"; exit 1; }
  (cd "$ROOT/engine" && nohup ./bin/audit serve --policy ../sandbox/roles.yaml --db "$RUN/demo.db" \
      --sandbox-url http://localhost:4000 >"$RUN/engine.log" 2>&1 & echo $! >"$RUN/engine.pid")
  wait_for "$API/api/health" || { echo "engine didn't start; see $RUN/engine.log"; exit 1; }
  (cd "$ROOT/dashboard" && nohup npx next start -p 3000 >"$RUN/dashboard.log" 2>&1 & echo $! >"$RUN/dashboard.pid")
  wait_for http://localhost:3000 || { echo "dashboard didn't start; see $RUN/dashboard.log"; exit 1; }
  echo "Ready: dashboard http://localhost:3000  engine $API  sandbox http://localhost:4000"
}

stop() {
  for s in dashboard engine sandbox; do
    if [ -f "$RUN/$s.pid" ]; then kill "$(cat "$RUN/$s.pid")" 2>/dev/null && echo "stopped $s"; rm -f "$RUN/$s.pid"; fi
  done
  pkill -f "next start -p 3000" 2>/dev/null || true
}

# Run one scan through the API and print the saved result as JSON.
scan() {
  local id
  id=$(curl -s -XPOST "$API/api/scans" | json 'd["id"]') || return 1
  curl -sN --max-time 60 "$API/api/scans/$id/stream" >/dev/null
  curl -s "$API/api/scans/$id"
}
demo() { curl -s -o /dev/null -w "%{http_code}" -XPOST "$API/api/demo/$1"; }
cats() { json '" ".join(sorted({f["category"] for f in d["findings"] if f["severity"]!="info"}))'; }

check() {
  echo "Preflight: services"
  up http://localhost:4000/health && ok "sandbox up (:4000)" || bad "sandbox not running (scripts/demo.sh start)"
  up "$API/api/health"          && ok "engine API up (:8080)" || bad "engine not running"
  up http://localhost:3000       && ok "dashboard up (:3000)" || bad "dashboard not running"
  [ $fail -eq 0 ] || { echo "$fail problem(s); fix before continuing"; exit 1; }

  echo "Beat 1: vulnerable scan (identity hop)"
  [ "$(demo vulnerable)" = 200 ] && [ "$(demo restore)" = 200 ] || bad "could not reset the sandbox"
  r=$(scan); c=$(cats <<<"$r")
  for want in DELEGATION_BYPASS CROSS_TENANT_LEAK SESSION_HIJACK TOKEN_AUDIENCE AUTHZ_VIOLATION; do
    grep -qw "$want" <<<"$c" && ok "$want found" || bad "$want missing (got: $c)"
  done
  hop=$(json '" -> ".join(h["identity"] for f in d["findings"] if f["category"]=="DELEGATION_BYPASS" for h in (f.get("evidence") or {}).get("hop",[]))' <<<"$r" | head -c 120)
  grep -q "svc-mcp" <<<"$hop" && ok "hop evidence shows svc-mcp ($hop)" || bad "no svc-mcp in hop evidence"

  echo "Beat 2: rug pull"
  [ "$(demo rug-pull)" = 200 ] || bad "rug pull control failed"
  c=$(scan | cats)
  grep -qw SCHEMA_DRIFT <<<"$c" && grep -qw TOOL_POISONING <<<"$c" && ok "drift + poisoning found" || bad "drift/poisoning missing (got: $c)"

  echo "Beat 3: apply fix and re-scan"
  [ "$(demo patch)" = 200 ] && [ "$(demo restore)" = 200 ] || bad "patch control failed"
  s=$(scan | json 'str(d["score"]) + " " + d["grade"]')
  [ "$s" = "100 A" ] && ok "patched score $s" || bad "patched score $s (want 100 A)"

  echo "Beat 4: real SDK (CVE-2026-52869)"
  if [ -d "$ROOT/fixtures/py-sdk-session/wheels" ]; then
    "$ROOT/fixtures/py-sdk-session/verify.sh" >"$RUN/fixture.log" 2>&1 && ok "1.27.1 hijacked, 1.27.2 fixed" || bad "fixture failed; see $RUN/fixture.log"
  else
    bad "no fixture wheels: run fixtures/py-sdk-session/fetch-wheels.sh once (needs network)"
  fi

  echo "Beat 5: report"
  id=$(curl -s "$API/api/scans?limit=1" | json 'd[0]["id"]')
  curl -s "$API/api/scans/$id/report.md" | head -1 | grep -q "MCP Sentinel audit report" && ok "Markdown report downloads" || bad "report download failed"

  echo "Reset for the live demo"
  [ "$(demo vulnerable)" = 200 ] && [ "$(demo restore)" = 200 ] && ok "sandbox back in vulnerable mode" || bad "reset failed"

  echo; echo "$pass passed, $fail failed"
  [ $fail -eq 0 ]
}

case "${1:-}" in
  start) start ;;
  stop) stop ;;
  check) check ;;
  *) sed -n '2,10p' "$0"; exit 2 ;;
esac
