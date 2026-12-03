#!/usr/bin/env bash
# One-time, needs network: download both SDK versions and their dependencies
# into ./wheels so run.sh and verify.sh work fully offline afterwards.
set -euo pipefail
cd "$(dirname "$0")"
PY=${PYTHON:-python3.13}
mkdir -p wheels
for req in requirements-vuln.txt requirements-fixed.txt; do
  "$PY" -m pip download --disable-pip-version-check -q -d wheels -r "$req"
done
echo "wheels ready: $(ls wheels | wc -l | tr -d ' ') files in $(pwd)/wheels"
