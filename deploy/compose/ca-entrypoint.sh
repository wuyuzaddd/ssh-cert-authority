#!/bin/sh
# Compose/dev entrypoint for CA and bootstrap processes. Runtime-only secrets
# are mounted as read-only files from least-privilege local volumes and
# exported only into the process environment; no secret is committed or baked
# into the image.
set -eu

RUNTIME_DIR="${SSHCA_COMPOSE_RUNTIME_DIR:-/run/sshca}"
POSTGRES_DIR="${SSHCA_COMPOSE_POSTGRES_DIR:-/run/sshca-postgres}"
OPENBAO_DIR="${SSHCA_COMPOSE_OPENBAO_DIR:-/run/sshca-openbao}"
IDP_DIR="${SSHCA_COMPOSE_IDP_DIR:-/run/sshca-idp}"

if [ -z "${SSHCA_TOKEN_HMAC_SECRET:-}" ] && [ -s "$RUNTIME_DIR/token-hmac-secret" ]; then
  SSHCA_TOKEN_HMAC_SECRET="$(cat "$RUNTIME_DIR/token-hmac-secret")"
  export SSHCA_TOKEN_HMAC_SECRET
fi
if [ -z "${SSHCA_OPENBAO_TOKEN:-}" ] && [ -s "$OPENBAO_DIR/openbao-token" ]; then
  SSHCA_OPENBAO_TOKEN="$(cat "$OPENBAO_DIR/openbao-token")"
  export SSHCA_OPENBAO_TOKEN
fi
if [ -z "${SSHCA_POLICY_ATTRIBUTE_TOKEN:-}" ] && [ -s "$IDP_DIR/idp-token" ]; then
  SSHCA_POLICY_ATTRIBUTE_TOKEN="$(cat "$IDP_DIR/idp-token")"
  export SSHCA_POLICY_ATTRIBUTE_TOKEN
fi
if [ -z "${SSHCA_DATABASE_URL:-}" ] && [ -s "$POSTGRES_DIR/postgres-password" ]; then
  postgres_password="$(cat "$POSTGRES_DIR/postgres-password")"
  SSHCA_DATABASE_URL="postgres://sshca:${postgres_password}@${SSHCA_COMPOSE_DB_HOST:-postgres}:5432/sshca?sslmode=disable"
  export SSHCA_DATABASE_URL
  unset postgres_password
fi

exec "$@"
