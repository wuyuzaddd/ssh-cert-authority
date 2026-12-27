#!/usr/bin/env bash
# Local/CI test wrapper for ssh-cert-authority.
# Local runs are CPU-bounded; GitHub Actions has no artificial CPU limit.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

LAUNCH=()
GOARGS=()
if [ "${GITHUB_ACTIONS:-}" = "true" ] || [ -n "${CI:-}" ]; then
  :
else
  GOARGS=(-p "${AGENT_GO_PARALLEL:-4}")
  if command -v taskset >/dev/null 2>&1; then
    LAUNCH=(taskset -c "${AGENT_CPUS:-0-3}" env "GOMAXPROCS=${GOMAXPROCS:-4}")
  else
    LAUNCH=(env "GOMAXPROCS=${GOMAXPROCS:-4}")
  fi
fi

run() {
  if [ "${#LAUNCH[@]}" -gt 0 ]; then
    "${LAUNCH[@]}" "$@"
  else
    "$@"
  fi
}

PYTHONDONTWRITEBYTECODE=1 python3 scripts/test_loadtest_storage.py
PYTHONDONTWRITEBYTECODE=1 python3 scripts/test_loadtest_script.py

if [ -n "$(gofmt -l .)" ]; then
  echo "gofmt needs to run on:" >&2
  gofmt -l . >&2
  exit 1
fi
run go vet ./...
if [ "$#" -gt 0 ]; then
  run go test "${GOARGS[@]}" "$@"
else
  run go test "${GOARGS[@]}" ./...
fi
echo "ssh-cert-authority agent-test passed"
