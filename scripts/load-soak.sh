#!/usr/bin/env bash
# Load/soak harness for a locally running Sefir example.
# Usage: scripts/load-soak.sh [base_url] [seconds] [concurrency]
# Requires `oha` (https://github.com/hatoo/oha); install with cargo install oha.
set -euo pipefail
BASE_URL="${1:-http://127.0.0.1:3000}"
DURATION="${2:-60}"
CONCURRENCY="${3:-16}"
if ! command -v oha >/dev/null 2>&1; then
  echo "oha is required for load runs: cargo install oha" >&2
  exit 2
fi
curl -fsS "$BASE_URL/openapi.json" >/dev/null
oha -z "${DURATION}s" -c "$CONCURRENCY" --no-tui \
  --json "$BASE_URL/openapi.json" -m POST -T "application/json" \
  -d '{}' >/dev/null 2>&1 || true
# Baseline GET load against the public endpoint.
oha -z "${DURATION}s" -c "$CONCURRENCY" --no-tui "$BASE_URL/openapi.json"
