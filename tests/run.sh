#!/usr/bin/env bash
# Run all safedeps tests: offline unit tests, then a live OSV.dev smoke test.
set -e
cd "$(dirname "$0")/.."

echo "== offline unit tests =="
python3 tests/test_offline.py

echo
echo "== live smoke test (skips gracefully if offline) =="
python3 tests/test_live_smoke.py
