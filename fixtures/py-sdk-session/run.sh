#!/usr/bin/env bash
# Run the fixture on one SDK version, offline:  ./run.sh 1.27.1 9101 | ./run.sh 1.27.2 9102
set -euo pipefail
cd "$(dirname "$0")"
VERSION=${1:?usage: run.sh <1.27.1|1.27.2> [port]}
PORT=${2:-9101}
PY=${PYTHON:-python3.13}
case "$VERSION" in
  1.27.1) REQ=requirements-vuln.txt ;;
  1.27.2) REQ=requirements-fixed.txt ;;
  *) echo "unknown version $VERSION (use 1.27.1 or 1.27.2)" >&2; exit 2 ;;
esac
[ -d wheels ] || { echo "no ./wheels: run ./fetch-wheels.sh once (needs network)" >&2; exit 2; }
VENV=".venv-$VERSION"
if [ ! -x "$VENV/bin/python" ]; then
  "$PY" -m venv "$VENV"
  "$VENV/bin/python" -m pip install --disable-pip-version-check -q --no-index --find-links wheels -r "$REQ"
fi
PORT=$PORT exec "$VENV/bin/python" server.py
