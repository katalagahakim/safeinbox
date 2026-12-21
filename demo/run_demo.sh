#!/usr/bin/env bash
# One-command offline demo. Works in Linux, macOS and Git Bash on Windows.
set -euo pipefail
cd "$(dirname "$0")/.."

PY="${PYTHON:-}"
for candidate in .venv/bin/python .venv/Scripts/python.exe python3 python; do
  [ -n "$PY" ] && break
  "$candidate" -c 'import sys, pyrage, nacl, yaml; sys.exit(sys.version_info < (3, 11))' 2>/dev/null && PY="$candidate"
done
if [ -z "$PY" ]; then
  echo "Dependencies missing. Run: python -m pip install -e '.[dev]'" >&2
  exit 1
fi
PYTHONPATH=src PYTHONUTF8=1 "$PY" demo/pipeline_demo.py
