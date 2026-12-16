#!/usr/bin/env bash
# S13/T151 trust-lifecycle E2E against the real compose CA/Postgres/mock
# OpenBao/IdP and Linux Target sshd:
# - device revocation (tokens/mTLS, approval capability, pending requests,
#   BreakGlass cache, KRL queue, concurrent issuance race, audit/device events);
# - KRL ETag/304/X-KRL-* headers, ssh-keygen -Q parsing and real sshd rejection;
# - CA public-key four-phase rotation and rollback drill through ca-admin and
#   HTTP bundle/KRL endpoints.
# See deploy/compose/E2E-COVERAGE.md for assertions and platform boundaries.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec python3 -B "$ROOT/scripts/trust_lifecycle_e2e.py" "$@"
