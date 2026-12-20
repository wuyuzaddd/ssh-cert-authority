#!/usr/bin/env bash
# S13 core access-flow E2E against the real compose CA/Postgres/mock KMS/IdP,
# Linux Target sshd and a TCP-only ProxyJump TransportHop sshd.
#
# Covered scenarios: DIRECT enrollment->request->approval->issuance->real sshd
# login, Via Transport Hop (ProxyJump), App Context degraded UNAVAILABLE/unknown
# risk flags, two-person approval (distinct Subjects, duplicate/same-person and
# non-routed denials) and Single-Device Mode audited exception. See
# deploy/compose/E2E-COVERAGE.md for the coverage matrix and platform boundaries.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec python3 "$ROOT/scripts/compose_e2e.py" "$@"
