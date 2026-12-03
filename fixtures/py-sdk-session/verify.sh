#!/usr/bin/env bash
# Proves MCP Sentinel catches CVE-2026-52869 in the unmodified official Python
# SDK: the session-binding probe must FAIL on mcp==1.27.1 and PASS on 1.27.2.
# Fully offline once ./fetch-wheels.sh has been run.
set -euo pipefail
cd "$(dirname "$0")"
ROOT=$(cd ../.. && pwd)
AUDIT="$ROOT/engine/bin/audit"
[ -x "$AUDIT" ] || (cd "$ROOT/engine" && go build -o bin/audit ./cmd/audit)
DB=$(mktemp -d)/fixture.db
fail=0

check() { # version port expected_exit expected_text
  local version=$1 port=$2 want_exit=$3 want=$4
  ./run.sh "$version" "$port" > "/tmp/mcp-fixture-$version.log" 2>&1 &
  local pid=$!
  disown "$pid"   # no job-control noise when we stop it
  trap 'kill $pid 2>/dev/null || true' RETURN
  for _ in $(seq 1 100); do curl -s -o /dev/null "http://127.0.0.1:$port/mcp" && break; sleep 0.2; done
  set +e
  out=$("$AUDIT" run --policy policy.yaml --mcp "http://127.0.0.1:$port/mcp" --base-url "http://127.0.0.1:$port" \
        --db "$DB" --no-color --details --fail-on high --log-level error 2>&1)
  code=$?
  set -e
  if [ "$code" = "$want_exit" ] && grep -q "$want" <<<"$out"; then
    echo "PASS  mcp==$version: exit $code, found \"$want\""
  else
    echo "FAIL  mcp==$version: exit $code (want $want_exit), \"$want\" not found"; echo "$out" | tail -25; fail=1
  fi
}

check 1.27.1 9101 1 "SESSION-HIJACK-bob"
check 1.27.2 9102 0 "No policy violations or integrity issues."
exit $fail
