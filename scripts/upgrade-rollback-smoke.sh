#!/usr/bin/env bash
# S13/T155 upgrade and rollback smoke for the Compose integration stack.
#
# What it verifies on an isolated fresh compose project (its own ports,
# volumes, networks and per-run image tags):
#   1. zero-to-deploy start, readiness, enrollment and a real CA-originated
#      REQUEST_RECEIVED audit event via POST /v1/certificates (waiting up to
#      30s for the async background linker to drain chain_seq=0 outbox rows
#      before snapshotting the audit-chain head);
#   2. deterministic previous-schema fixture: stop the CA, verify the schema is
#      at the latest embedded migration (0026), convert compact audit/idempotency
#      rows back to legacy columns, then remove the 0019-0026 schema changes/
#      records so the database is exactly at the previous release boundary
#      (0018) while existing data (device, bundle, KRL, audit chain, pending
#      request with secondary routes) stays intact. This is an explicit schema
#      fixture, NOT a claim that a previous CA binary was built/run;
#   3. upgrade: pre-upgrade pg_dump backup (0600, never on NAS/in repo), then
#      start the current CA image on the existing volumes so its real forward
#      migrations (0019-0026) run, including append_seq/append_pos backfill,
#      secondary-route backfill, lock-and-get functions and 0026 compact payload
#      storage/export-range backfill (BackfillAuditStorage); verify migration
#      application plus device/bundle/KRL/audit-chain preservation, create a
#      post-upgrade audit event (again waiting for the async linker to settle
#      chain_seq=0 rows) and independently verify the exported chain offline
#      with ca-audit-verify / ca-audit-export -action verify;
#   4. rollback: restore the pre-upgrade dump into a scratch database (pre-
#      upgrade schema/data check) and then into the live database, restart the
#      current CA image (re-applying forward migrations 0019-0026) and verify
#      state/audit chain match the pre-upgrade snapshot; post-upgrade events
#      are discarded by the restore by design.
#
# Limits (also in docs/deployment.md and deploy/compose/README.md): no previous
# v1.0.0 release image/binary exists yet, so this smoke does not rebuild/retag
# an identical image as a "previous" release or claim same-schema previous-image
# rollback, arbitrary schema downgrade, or production KMS/HSM key swap.
#
# Credentials: the Postgres DSN is never placed in host CLI arguments or docker
# inspect env; it is written to a 0600 temp file, mounted read-only for the
# one-shot audit export and removed after. The temp directory also holds
# generated keys/tokens/exports/backups and is 0700, removed on exit. The
# isolated project, volumes, networks and per-run image tags are removed unless
# SSHCA_COMPOSE_KEEP=1.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE_FILE="$ROOT/compose.yaml"
PROJECT="${SSHCA_COMPOSE_PROJECT:-sshca-s13-upgrade-$$}"

if [ ! -f "$COMPOSE_FILE" ]; then
  echo "upgrade-rollback smoke: missing $COMPOSE_FILE" >&2
  exit 1
fi
if [ -z "${SSHCA_CONTRACT_DIR:-}" ]; then
  SSHCA_CONTRACT_DIR="$(cd "$ROOT/.." && pwd)/sshCA-center"
fi
if [ ! -f "$SSHCA_CONTRACT_DIR/models/go/go.mod" ]; then
  echo "upgrade-rollback smoke: contract checkout not found at $SSHCA_CONTRACT_DIR (set SSHCA_CONTRACT_DIR)" >&2
  exit 1
fi
SSHCA_CONTRACT_DIR="$(cd "$SSHCA_CONTRACT_DIR" && pwd)"
export SSHCA_CONTRACT_DIR

for bin in docker curl openssl python3 ssh-keygen sha256sum; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    echo "upgrade-rollback smoke: required host tool '$bin' is not installed" >&2
    exit 1
  fi
done

if ! python3 "$ROOT/scripts/check_contract_pin.py" --contract-dir "$SSHCA_CONTRACT_DIR"; then
  echo "upgrade-rollback smoke: contract checkout does not match the CI-pinned tag" >&2
  exit 1
fi

ports=($(python3 - <<'PY'
import socket
sockets = []
ports = []
try:
    while len(ports) < 5:
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        if port in ports:
            sock.close()
            continue
        ports.append(port)
        sockets.append(sock)
    print(" ".join(str(port) for port in ports))
finally:
    for sock in sockets:
        sock.close()
PY
))
if [ "${#ports[@]}" -ne 5 ]; then
  echo "upgrade-rollback smoke: failed to allocate five distinct loopback ports" >&2
  exit 1
fi
: "${SSHCA_COMPOSE_CA_PORT:=${ports[0]}}"
: "${SSHCA_COMPOSE_PG_PORT:=${ports[1]}}"
: "${SSHCA_COMPOSE_OPENBAO_PORT:=${ports[2]}}"
: "${SSHCA_COMPOSE_IDP_PORT:=${ports[3]}}"
: "${SSHCA_COMPOSE_SSH_PORT:=${ports[4]}}"
export SSHCA_COMPOSE_CA_PORT SSHCA_COMPOSE_PG_PORT SSHCA_COMPOSE_OPENBAO_PORT \
  SSHCA_COMPOSE_IDP_PORT SSHCA_COMPOSE_SSH_PORT

TMP="$(mktemp -d "${TMPDIR:-/tmp}/sshca-upgrade-rollback.XXXXXX")"
chmod 700 "$TMP"

# Per-run unique image tags so concurrent runs never mutate/overwrite a shared
# global :local/:previous image. The override only changes image names; all
# other compose settings come from compose.yaml.
IMAGE_PREFIX="$(printf '%s' "sshca-$PROJECT" | tr 'A-Z' 'a-z' | tr -c 'a-z0-9._-' '-')"
IMAGE_PREFIX="${IMAGE_PREFIX%-}"
cat > "$TMP/compose.images.yaml" <<EOF
services:
  ca-init:
    image: ${IMAGE_PREFIX}-ca-init:local
  mock-openbao:
    image: ${IMAGE_PREFIX}-mock-openbao:local
  mock-idp:
    image: ${IMAGE_PREFIX}-mock-idp:local
  ca-bootstrap:
    image: ${IMAGE_PREFIX}-ca:local
  ca:
    image: ${IMAGE_PREFIX}-ca:local
  target-sshd:
    image: ${IMAGE_PREFIX}-target-sshd:local
EOF

compose() {
  docker compose -p "$PROJECT" -f "$COMPOSE_FILE" -f "$TMP/compose.images.yaml" "$@"
}

fail() {
  echo "upgrade-rollback smoke: $*" >&2
  exit 1
}

cleanup_stack() {
  if [ "${SSHCA_COMPOSE_KEEP:-0}" = "1" ]; then
    echo "upgrade-rollback smoke: SSHCA_COMPOSE_KEEP=1, keeping project $PROJECT and its images" >&2
    return 0
  fi
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  for name in ca-init mock-openbao mock-idp ca target-sshd; do
    docker image rm "${IMAGE_PREFIX}-${name}:local" >/dev/null 2>&1 || true
  done
}

dump_diagnostics() {
  echo "upgrade-rollback smoke: FAILED, collecting diagnostics for project $PROJECT" >&2
  compose ps -a >&2 || true
  compose logs --no-color --tail=160 ca-init ca-bootstrap postgres mock-openbao mock-idp ca >&2 || true
}

on_exit() {
  local status=$?
  trap - EXIT
  if [ "$status" -ne 0 ]; then
    dump_diagnostics
  fi
  cleanup_stack || true
  rm -rf "$TMP"
  if [ "$status" -eq 0 ]; then
    echo "upgrade-rollback smoke passed (project $PROJECT)"
  fi
  exit "$status"
}
trap on_exit EXIT
trap 'exit 130' INT TERM

# --- start zero-to-deploy stack -------------------------------------------
compose up -d --build

compose cp ca:/run/sshca/server-ca.pem "$TMP/server-ca.pem" >/dev/null 2>&1 ||
  fail "unable to copy server-ca.pem from ca container"
chmod 600 "$TMP/server-ca.pem"

wait_ready() {
  local path="$1" want="$2" deadline=$((SECONDS + 120))
  while [ "$SECONDS" -lt "$deadline" ]; do
    local out
    if out="$(curl -fsS --max-time 3 --cacert "$TMP/server-ca.pem" \
      "https://127.0.0.1:${SSHCA_COMPOSE_CA_PORT}${path}" 2>/dev/null)" &&
      [ "$out" = "$want" ]; then
      return 0
    fi
    sleep 1
  done
  return 1
}
wait_ready /healthz ok || fail "CA /healthz did not become ok"
wait_ready /readyz ready || fail "CA /readyz did not become ready"

# --- enroll a Linux headless device ---------------------------------------
device_uuid="22222222-2222-4222-8222-222222222222"
subject_uuid="11111111-1111-4111-8111-111111111111"
subject_account="upgrade-smoke@corp.example.com"

if ! token_output="$(compose run --rm --no-deps -T ca ca-admin enrollment-token issue \
  --device-uuid "$device_uuid" \
  --client-type LINUX_GUI \
  --subject-uuid "$subject_uuid" \
  --subject-account "$subject_account" \
  --subject-type HUMAN --ttl 1h --actor upgrade-smoke 2>"$TMP/token-issue.err")"; then
  fail "ca-admin enrollment-token issue failed"
fi
enroll_token="$(printf '%s\n' "$token_output" | sed -n 's/^token: //p')"
unset token_output
[ -n "$enroll_token" ] || fail "ca-admin did not print a one-time enrollment token"
printf '%s' "$enroll_token" > "$TMP/enroll-token"
chmod 600 "$TMP/enroll-token"
unset enroll_token

openssl ecparam -name prime256v1 -genkey -noout -out "$TMP/device-key.pem" 2>/dev/null ||
  fail "unable to generate device key"
chmod 600 "$TMP/device-key.pem"
openssl req -new -key "$TMP/device-key.pem" -out "$TMP/device.csr.pem" \
  -subj "/CN=upgrade-smoke-device" 2>/dev/null || fail "unable to generate device CSR"

python3 - "$TMP/device.csr.pem" "$TMP/enroll.json" "$device_uuid" "$subject_uuid" "$subject_account" <<'PY'
import json
import sys
body = {
    "device_uuid": sys.argv[3],
    "hostname": "upgrade-smoke-device",
    "platform": "LINUX",
    "client_type": "LINUX_GUI",
    "subject_uuid": sys.argv[4],
    "subject_account": sys.argv[5],
    "csr_pem": open(sys.argv[1], encoding="utf-8").read(),
}
with open(sys.argv[2], "w", encoding="utf-8") as f:
    json.dump(body, f)
PY
chmod 600 "$TMP/enroll.json"
printf 'Authorization: Bearer ' > "$TMP/enroll-auth"
cat "$TMP/enroll-token" >> "$TMP/enroll-auth"
chmod 600 "$TMP/enroll-auth"

enroll_status="$(curl -sS --max-time 15 --cacert "$TMP/server-ca.pem" \
  -o "$TMP/enroll-response.json" -w '%{http_code}' \
  -X POST "https://127.0.0.1:${SSHCA_COMPOSE_CA_PORT}/v1/devices/enroll" \
  -H @"$TMP/enroll-auth" -H "Idempotency-Key: upgrade-smoke-enroll-1" \
  -H "Content-Type: application/json" --data-binary @"$TMP/enroll.json")" ||
  fail "device enrollment request failed"
[ "$enroll_status" = "201" ] || fail "device enrollment returned HTTP $enroll_status, want 201"

python3 - "$TMP/enroll-response.json" "$TMP/device-cert.pem" "$TMP/device-auth" <<'PY'
import json
import sys
response = json.load(open(sys.argv[1], encoding="utf-8"))
assert response.get("device_uuid") == "22222222-2222-4222-8222-222222222222", response
cert = response.get("mtls_certificate_pem") or ""
assert "BEGIN CERTIFICATE" in cert, "missing mTLS certificate"
assert response.get("device_token"), "missing device token"
with open(sys.argv[2], "w", encoding="utf-8") as f:
    f.write(cert)
with open(sys.argv[3], "w", encoding="utf-8") as f:
    f.write("Authorization: Bearer %s\n" % response["device_token"])
PY
chmod 600 "$TMP/device-cert.pem" "$TMP/device-auth"
rm -f "$TMP/enroll-token" "$TMP/enroll-auth" "$TMP/enroll.json"

# --- helpers ---------------------------------------------------------------
create_audit_request() {
  local idem="$1"
  python3 - "$TMP/ca-request-$idem.json" "$device_uuid" "$subject_uuid" "$subject_account" <<'PY'
import json
import sys
body = {
    "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFUEKYtKIbnZAfHzv1NPWoJwq9grjDpDKUGC1A0370Zg upgrade-smoke@host",
    "ttl_seconds": 300,
    "principals": ["smoke"],
    "audit": {
        "ConnectionMode": "DIRECT",
        "Subject_UUID": sys.argv[3],
        "Subject_Account": sys.argv[4],
        "Subject_Type": "HUMAN",
        "Initiator_UUID": sys.argv[2],
        "Initiator_Hostname": "upgrade-smoke-device",
        "Initiator_IP": "10.10.20.15",
        "Initiator_Platform": "LINUX",
        "Target_UUID": "33333333-3333-4333-8333-333333333333",
        "Target_Hostname": "upgrade-smoke-target",
        "Target_IP": "10.10.30.8",
        "App_Context": "ssh",
        "App_Context_Source": "DECLARED",
    },
}
with open(sys.argv[1], "w", encoding="utf-8") as f:
    json.dump(body, f)
PY
  local status
  status="$(curl -sS --max-time 15 --cacert "$TMP/server-ca.pem" \
    --cert "$TMP/device-cert.pem" --key "$TMP/device-key.pem" \
    -o "$TMP/ca-request-response-$idem.json" -w '%{http_code}' \
    -X POST "https://127.0.0.1:${SSHCA_COMPOSE_CA_PORT}/v1/certificates" \
    -H @"$TMP/device-auth" -H "Idempotency-Key: upgrade-smoke-$idem" \
    -H "Content-Type: application/json" \
    --data-binary @"$TMP/ca-request-$idem.json")" ||
    fail "certificate request $idem failed"
  [ "$status" = "202" ] || fail "certificate request $idem returned HTTP $status, want 202"
  # POST /v1/certificates returns 202 after committing the durable audit outbox
  # row; the background linker assigns chain_seq/record_hash asynchronously.
  # Wait for the schema-0026 outbox to settle before any chain-head snapshot or
  # offline export can observe a later chain head.
  wait_audit_chain_settled "$idem"
}

db_value() {
  local sql="$1" db="${2:-sshca}"
  compose exec -T -e "SQL=$sql" -e "DB=$db" postgres sh -c '
    export PGPASSWORD="$(cat /run/sshca-postgres/postgres-password)"
    psql -v ON_ERROR_STOP=1 -U sshca -d "$DB" -tAc "$SQL"
  ' | tr -d '\r' | sed '/^[[:space:]]*$/d' | head -n 1
}

wait_audit_chain_settled() {
  local label="$1" deadline=$((SECONDS + 30)) pending
  while [ "$SECONDS" -lt "$deadline" ]; do
    pending="$(db_value "SELECT count(*) FROM audit_events WHERE chain_seq = 0")" ||
      fail "unable to query unlinked audit rows while waiting for linker ($label)"
    case "$pending" in
      ''|*[!0-9]*) fail "invalid unlinked audit row count '$pending' ($label)" ;;
    esac
    if [ "$pending" = "0" ]; then
      return 0
    fi
    sleep 0.2
  done
  fail "timed out after 30s waiting for background audit linker to settle $label ($pending unlinked audit row(s) remain)"
}

capture_state() {
  local prefix="$1"
  local status
  status="$(curl -sS --max-time 15 --cacert "$TMP/server-ca.pem" \
    --cert "$TMP/device-cert.pem" --key "$TMP/device-key.pem" \
    -o "$TMP/$prefix-device.json" -w '%{http_code}' \
    -H @"$TMP/device-auth" \
    "https://127.0.0.1:${SSHCA_COMPOSE_CA_PORT}/v1/devices/$device_uuid")" ||
    fail "device status request failed ($prefix)"
  [ "$status" = "200" ] || fail "device status returned HTTP $status ($prefix), want 200"
  python3 - "$TMP/$prefix-device.json" "$TMP/$prefix-device.normalized" <<'PY'
import json
import sys

def normalize(value):
    if isinstance(value, dict):
        return {k: normalize(v) for k, v in value.items() if k != "last_seen_at"}
    if isinstance(value, list):
        return [normalize(v) for v in value]
    return value

data = json.load(open(sys.argv[1], encoding="utf-8"))
with open(sys.argv[2], "w", encoding="utf-8") as f:
    json.dump(normalize(data), f, sort_keys=True)
PY

  status="$(curl -sS --max-time 15 --cacert "$TMP/server-ca.pem" \
    --cert "$TMP/device-cert.pem" --key "$TMP/device-key.pem" \
    -D "$TMP/$prefix-bundle.headers" -o "$TMP/$prefix-bundle.json" \
    -w '%{http_code}' -H @"$TMP/device-auth" \
    "https://127.0.0.1:${SSHCA_COMPOSE_CA_PORT}/v1/ca/public-keys")" ||
    fail "bundle request failed ($prefix)"
  [ "$status" = "200" ] || fail "bundle returned HTTP $status ($prefix), want 200"

  status="$(curl -sS --max-time 15 --cacert "$TMP/server-ca.pem" \
    --cert "$TMP/device-cert.pem" --key "$TMP/device-key.pem" \
    -D "$TMP/$prefix-krl.headers" -o "$TMP/$prefix-krl.bin" \
    -w '%{http_code}' -H @"$TMP/device-auth" \
    "https://127.0.0.1:${SSHCA_COMPOSE_CA_PORT}/v1/revocations/krl")" ||
    fail "KRL request failed ($prefix)"
  [ "$status" = "200" ] || fail "KRL returned HTTP $status ($prefix), want 200"
  sha256sum "$TMP/$prefix-krl.bin" | awk '{print $1}' > "$TMP/$prefix-krl.sha256"
  sed -n 's/^[Ee][Tt][Aa][Gg]: *//p' "$TMP/$prefix-krl.headers" | tr -d '\r' > "$TMP/$prefix-krl.etag"
  sed -n 's/^[Ee][Tt][Aa][Gg]: *//p' "$TMP/$prefix-bundle.headers" | tr -d '\r' > "$TMP/$prefix-bundle.etag"
  db_value "SELECT last_seq || ' ' || last_hash FROM audit_chain WHERE id=1" > "$TMP/$prefix-chain.txt"
  [ -s "$TMP/$prefix-chain.txt" ] || fail "audit_chain head missing ($prefix)"
  db_value "SELECT count(*) FROM devices" > "$TMP/$prefix-devices.txt"
  db_value "SELECT count(*) FROM audit_events" > "$TMP/$prefix-audit-events.txt"
}

assert_state_preserved() {
  local before="$1" after="$2"
  for item in device.normalized bundle.json bundle.etag krl.bin krl.sha256 krl.etag chain.txt; do
    cmp -s "$TMP/$before-$item" "$TMP/$after-$item" ||
      fail "state changed across $before -> $after: $item"
  done
}

export_audit() {
  local label="$1"
  local db_password dsn export_dir dsn_file
  export_dir="$TMP/export-$label"
  mkdir -p "$export_dir"
  chmod 700 "$export_dir"
  db_password="$(compose exec -T postgres sh -c 'cat /run/sshca-postgres/postgres-password' | tr -d '\r\n')" ||
    fail "unable to read Postgres password for audit export"
  [ -n "$db_password" ] || fail "empty Postgres password for audit export"
  dsn="postgres://sshca:${db_password}@postgres:5432/sshca?sslmode=disable"
  unset db_password
  # Never put the DSN on host argv or in compose environment: mount it as a
  # 0600 file read inside the container by a minimal entrypoint, then delete.
  dsn_file="$TMP/audit-dsn-$label"
  ( umask 077; printf '%s' "$dsn" > "$dsn_file" )
  chmod 600 "$dsn_file"
  unset dsn
  if ! compose run --rm --no-deps -T --user "$(id -u):$(id -g)" \
    --entrypoint /bin/sh \
    --volume "$export_dir:/export" \
    --volume "$dsn_file:/run/sshca-audit-dsn:ro" \
    ca -c 'export SSHCA_DATABASE_URL="$(cat /run/sshca-audit-dsn)"; exec ca-audit-export -action export -dir /export -limit 1000' \
    > "$TMP/export-$label.txt"; then
    rm -f "$dsn_file"
    fail "ca-audit-export failed ($label)"
  fi
  rm -f "$dsn_file"
  grep -Eq 'exported=[1-9][0-9]* failed=0' "$TMP/export-$label.txt" ||
    fail "ca-audit-export did not export pending events with failed=0 ($label)"
}

verify_audit_dir() {
  local label="$1"
  local head_line head_seq head_hash
  head_line="$(cat "$TMP/$label-chain.txt" 2>/dev/null || true)"
  if [ -z "$head_line" ]; then
    head_line="$(db_value "SELECT last_seq || ' ' || last_hash FROM audit_chain WHERE id=1")"
  fi
  head_seq="${head_line%% *}"
  head_hash="${head_line##* }"
  printf '%s' "$head_hash" | grep -Eq '^[0-9a-f]{64}$' || fail "invalid audit chain head hash ($label)"
  printf '%s' "$head_seq" | grep -Eq '^[0-9]+$' || fail "invalid audit chain head seq ($label)"

  if ! python3 - "$TMP/export-$label/manifest.jsonl" "$TMP/final-meta-$label.txt" "$TMP/first-meta-$label.txt" <<'PY'
import json
import sys
entries = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
assert entries, "export manifest is empty"
first = entries[0]
last = entries[-1]
with open(sys.argv[2], "w", encoding="utf-8") as f:
    f.write("%s %d %s\n" % (last["file_name"], last["start_seq"], last["prev_record_hash"]))
with open(sys.argv[3], "w", encoding="utf-8") as f:
    f.write("%d %s\n" % (first["start_seq"], first["prev_record_hash"]))
PY
  then
    fail "unable to read export manifest ($label)"
  fi
  read -r final_file final_start_seq final_start_hash < "$TMP/final-meta-$label.txt"
  read -r first_start_seq first_start_hash < "$TMP/first-meta-$label.txt"
  compose run --rm --no-deps -T --user "$(id -u):$(id -g)" \
    --entrypoint /bin/sh --volume "$TMP/export-$label:/export" \
    -e "FINAL_FILE=$final_file" \
    -e "FINAL_START_SEQ=$final_start_seq" \
    -e "FINAL_START_HASH=$final_start_hash" \
    -e "FIRST_START_SEQ=$first_start_seq" \
    -e "FIRST_START_HASH=$first_start_hash" \
    -e "HEAD_SEQ=$head_seq" \
    -e "HEAD_HASH=$head_hash" \
    ca -c '
      set -eu
      ca-audit-export -action verify -dir /export \
        -start-seq "$FIRST_START_SEQ" -start-hash "$FIRST_START_HASH" \
        -expect-head-seq "$HEAD_SEQ" -expect-head-hash "$HEAD_HASH"
      ca-audit-verify -input "/export/$FINAL_FILE" \
        -start-seq "$FINAL_START_SEQ" -start-hash "$FINAL_START_HASH" \
        -expect-head-seq "$HEAD_SEQ" -expect-head-hash "$HEAD_HASH"
    ' >/dev/null || fail "offline audit chain verification failed ($label)"
}

# --- pre-upgrade state and real audit event --------------------------------
create_audit_request pre
pre_request_id="$(db_value "SELECT request_id FROM certificate_requests ORDER BY created_at DESC LIMIT 1")"
printf '%s' "$pre_request_id" | grep -Eq '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' ||
  fail "unable to locate the pre-upgrade certificate request"
pre_secondary_routes="$(db_value "SELECT count(*) FROM certificate_request_secondary_routes WHERE request_id = '$pre_request_id'")"
[ "$pre_secondary_routes" -ge 1 ] ||
  fail "pre-upgrade pending request has no secondary approver routes to backfill"
capture_state pre


convert_storage_to_legacy() {
  local db_password dsn dsn_file
  db_password="$(compose exec -T postgres sh -c 'cat /run/sshca-postgres/postgres-password' | tr -d '\r\n')" ||
    fail "unable to read Postgres password for legacy storage conversion"
  [ -n "$db_password" ] || fail "empty Postgres password for legacy storage conversion"
  dsn="postgres://sshca:${db_password}@postgres:5432/sshca?sslmode=disable"
  unset db_password
  dsn_file="$TMP/storage-legacy-dsn"
  ( umask 077; printf '%s' "$dsn" > "$dsn_file" )
  chmod 600 "$dsn_file"
  unset dsn
  if ! compose run --rm --no-deps -T --user "$(id -u):$(id -g)" \
    --entrypoint /bin/sh \
    --volume "$dsn_file:/run/sshca-storage-dsn:ro" \
    ca -c 'export SSHCA_DATABASE_URL="$(cat /run/sshca-storage-dsn)"; exec ca-admin storage-legacy' \
    > "$TMP/storage-legacy.txt"; then
    rm -f "$dsn_file"
    fail "ca-admin storage-legacy failed"
  fi
  rm -f "$dsn_file"
  grep -q 'storage-legacy complete' "$TMP/storage-legacy.txt" ||
    fail "ca-admin storage-legacy did not report completion"
}

# --- deterministic previous-schema fixture (schema at 0018, 0019-0026 removed)
latest_before_fixture="$(db_value "SELECT version FROM schema_migrations ORDER BY version DESC LIMIT 1")"
[ "$latest_before_fixture" = "0026_s13_audit_storage_compaction.sql" ] ||
  fail "unexpected latest migration before fixture: $latest_before_fixture"
fixture_version="0018_s13_enrollment_token_created_by.sql"
forward_latest="0026_s13_audit_storage_compaction.sql"
compose stop ca >/dev/null || fail "unable to stop ca before previous-schema fixture"
convert_storage_to_legacy
db_value "
  BEGIN;
  DELETE FROM schema_migrations WHERE version IN (
    '0019_s13_perf_indexes.sql',
    '0020_s13_request_secondary_routes.sql',
    '0021_s13_drop_hot_insert_indexes.sql',
    '0022_s13_lock_and_get_functions.sql',
    '0023_s13_lock_and_get_issuance.sql',
    '0024_s13_shared_trust_lock.sql',
    '0026_s13_audit_storage_compaction.sql'
  );
  DROP FUNCTION IF EXISTS sshca_lock_device_and_get_request(uuid);
  DROP FUNCTION IF EXISTS sshca_lock_trust_and_get_ca_key(text);
  DROP FUNCTION IF EXISTS sshca_lock_and_get_audit_batch(text, uuid);
  DROP FUNCTION IF EXISTS sshca_lock_and_get_idempotency(text, text, text);
  DROP TABLE IF EXISTS audit_export_ranges;
  DROP INDEX IF EXISTS audit_events_export_legacy_idx;
  ALTER TABLE audit_events DROP CONSTRAINT IF EXISTS audit_events_payload_encoding_check;
  ALTER TABLE idempotency_keys DROP CONSTRAINT IF EXISTS idempotency_keys_response_encoding_check;
  ALTER TABLE audit_batches DROP CONSTRAINT IF EXISTS audit_batches_canonical_encoding_check;
  ALTER TABLE audit_events DROP COLUMN IF EXISTS payload_compact;
  ALTER TABLE audit_events DROP COLUMN IF EXISTS payload_encoding;
  ALTER TABLE audit_events DROP COLUMN IF EXISTS export_tracked;
  ALTER TABLE idempotency_keys DROP COLUMN IF EXISTS response_compact;
  ALTER TABLE idempotency_keys DROP COLUMN IF EXISTS response_encoding;
  ALTER TABLE audit_batches DROP COLUMN IF EXISTS canonical_compact;
  ALTER TABLE audit_batches DROP COLUMN IF EXISTS canonical_encoding;
  ALTER TABLE audit_events ALTER COLUMN payload SET NOT NULL;
  ALTER TABLE idempotency_keys ALTER COLUMN response SET NOT NULL;
  ALTER TABLE audit_batches ALTER COLUMN canonical_bytes SET NOT NULL;
  CREATE INDEX IF NOT EXISTS audit_events_batch_idx ON audit_events (batch_id) WHERE batch_id IS NOT NULL;
  DROP TABLE IF EXISTS certificate_request_secondary_routes;
  DROP INDEX IF EXISTS certificate_requests_pending_owner_idx;
  DROP INDEX IF EXISTS certificate_requests_pending_approver_idx;
  DROP INDEX IF EXISTS audit_events_unlinked_idx;
  DROP INDEX IF EXISTS audit_events_chain_seq_key;
  ALTER TABLE audit_events DROP COLUMN IF EXISTS append_pos;
  ALTER TABLE audit_events DROP COLUMN IF EXISTS append_seq;
  DROP SEQUENCE IF EXISTS audit_events_append_seq_seq;
  CREATE UNIQUE INDEX audit_events_chain_seq_key ON audit_events (chain_seq);
  CREATE INDEX IF NOT EXISTS idempotency_keys_expiry_idx ON idempotency_keys (expires_at);
  CREATE INDEX IF NOT EXISTS certificate_requests_expiry_idx ON certificate_requests (status, expires_at) WHERE status = 'PENDING';
  CREATE INDEX IF NOT EXISTS audit_events_worm_pending_idx ON audit_events (chain_seq) WHERE outbox_state = 'PENDING';
  CREATE INDEX IF NOT EXISTS audit_events_worm_retry_idx ON audit_events (next_attempt_at) WHERE outbox_state = 'PENDING';
  CREATE INDEX IF NOT EXISTS audit_events_outbox_idx ON audit_events (outbox_state, recorded_at);
  CREATE INDEX IF NOT EXISTS audit_events_request_idx ON audit_events (request_id, event_time);
  COMMIT;
  SELECT 'ok';
" >/dev/null || fail "unable to apply previous-schema fixture"
fixture_latest="$(db_value "SELECT version FROM schema_migrations ORDER BY version DESC LIMIT 1")"
[ "$fixture_latest" = "$fixture_version" ] ||
  fail "previous-schema fixture latest migration is $fixture_latest, want $fixture_version"
fixture_column="$(db_value "SELECT count(*) FROM information_schema.columns WHERE table_name='enrollment_tokens' AND column_name='created_by'")"
[ "$fixture_column" = "1" ] ||
  fail "previous-schema fixture lost enrollment_tokens.created_by column from 0018"
fixture_append_columns="$(db_value "SELECT count(*) FROM information_schema.columns WHERE table_name='audit_events' AND column_name IN ('append_seq','append_pos')")"
[ "$fixture_append_columns" = "0" ] ||
  fail "previous-schema fixture still has audit_events.append_seq/append_pos columns"
fixture_secondary_table="$(db_value "SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_name='certificate_request_secondary_routes'")"
[ "$fixture_secondary_table" = "0" ] ||
  fail "previous-schema fixture still has certificate_request_secondary_routes table"
fixture_functions="$(db_value "SELECT count(*) FROM pg_proc WHERE proname IN ('sshca_lock_and_get_idempotency','sshca_lock_and_get_audit_batch','sshca_lock_trust_and_get_ca_key','sshca_lock_device_and_get_request')")"
[ "$fixture_functions" = "0" ] ||
  fail "previous-schema fixture still has 0022/0023/0024 lock-and-get functions"
fixture_ranges="$(db_value "SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_name='audit_export_ranges'")"
[ "$fixture_ranges" = "0" ] ||
  fail "previous-schema fixture still has 0026 audit_export_ranges table"
fixture_compact_columns="$(db_value "SELECT count(*) FROM information_schema.columns WHERE table_name IN ('audit_events','idempotency_keys','audit_batches') AND column_name IN ('payload_compact','payload_encoding','export_tracked','response_compact','response_encoding','canonical_compact','canonical_encoding')")"
[ "$fixture_compact_columns" = "0" ] ||
  fail "previous-schema fixture still has 0026 compact storage columns"
fixture_payload_not_null="$(db_value "SELECT is_nullable FROM information_schema.columns WHERE table_name='audit_events' AND column_name='payload'")"
[ "$fixture_payload_not_null" = "NO" ] ||
  fail "previous-schema fixture did not restore audit_events.payload NOT NULL"
fixture_pending_indexes="$(db_value "SELECT count(*) FROM pg_indexes WHERE schemaname='public' AND indexname IN ('certificate_requests_pending_owner_idx','certificate_requests_pending_approver_idx')")"
[ "$fixture_pending_indexes" = "0" ] ||
  fail "previous-schema fixture still has 0019 pending-request indexes"
[ "$(db_value "SELECT last_seq || ' ' || last_hash FROM audit_chain WHERE id=1")" = "$(cat "$TMP/pre-chain.txt")" ] ||
  fail "previous-schema fixture changed the audit-chain head"

# --- pre-upgrade pg_dump backup (previous schema + state) -------------------
compose exec -T postgres sh -c '
  export PGPASSWORD="$(cat /run/sshca-postgres/postgres-password)"
  pg_dump -U sshca -d sshca
' > "$TMP/pre-upgrade.sql" || fail "pg_dump backup failed"
chmod 600 "$TMP/pre-upgrade.sql"
[ -s "$TMP/pre-upgrade.sql" ] || fail "pg_dump backup is empty"

# --- upgrade: current image applies real forward migrations 0019-0026 -------
compose up -d --no-build --force-recreate --no-deps ca
wait_ready /healthz ok || fail "CA /healthz failed after upgrade"
wait_ready /readyz ready || fail "CA /readyz failed after upgrade"
latest_after_upgrade="$(db_value "SELECT version FROM schema_migrations ORDER BY version DESC LIMIT 1")"
[ "$latest_after_upgrade" = "$forward_latest" ] ||
  fail "forward migrations did not apply $forward_latest (got $latest_after_upgrade)"
for migration in \
  0019_s13_perf_indexes.sql \
  0020_s13_request_secondary_routes.sql \
  0021_s13_drop_hot_insert_indexes.sql \
  0022_s13_lock_and_get_functions.sql \
  0023_s13_lock_and_get_issuance.sql \
  0024_s13_shared_trust_lock.sql \
  0026_s13_audit_storage_compaction.sql; do
  applied="$(db_value "SELECT count(*) FROM schema_migrations WHERE version = '$migration'")"
  [ "$applied" = "1" ] ||
    fail "forward migration $migration was not recorded"
done
migrated_column="$(db_value "SELECT count(*) FROM information_schema.columns WHERE table_name='enrollment_tokens' AND column_name='created_by'")"
[ "$migrated_column" = "1" ] ||
  fail "forward migration 0018 boundary lost enrollment_tokens.created_by"
migrated_append_columns="$(db_value "SELECT count(*) FROM information_schema.columns WHERE table_name='audit_events' AND column_name IN ('append_seq','append_pos')")"
[ "$migrated_append_columns" = "2" ] ||
  fail "forward migration 0019 did not restore audit_events.append_seq/append_pos"
append_seq_bad="$(db_value "SELECT count(*) FROM audit_events WHERE chain_seq > 0 AND (append_seq IS NULL OR append_seq <> chain_seq)")"
[ "$append_seq_bad" = "0" ] ||
  fail "forward migration 0019 backfilled append_seq incorrectly for $append_seq_bad existing audit row(s)"
migrated_secondary_table="$(db_value "SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_name='certificate_request_secondary_routes'")"
[ "$migrated_secondary_table" = "1" ] ||
  fail "forward migration 0020 did not create certificate_request_secondary_routes"
migrated_secondary_routes="$(db_value "SELECT count(*) FROM certificate_request_secondary_routes WHERE request_id = '$pre_request_id'")"
[ "$migrated_secondary_routes" = "$pre_secondary_routes" ] ||
  fail "forward migration 0020 backfilled $migrated_secondary_routes secondary route(s), want $pre_secondary_routes"
migrated_functions="$(db_value "SELECT count(*) FROM pg_proc WHERE proname IN ('sshca_lock_and_get_idempotency','sshca_lock_and_get_audit_batch','sshca_lock_trust_and_get_ca_key','sshca_lock_device_and_get_request')")"
[ "$migrated_functions" = "4" ] ||
  fail "forward migrations 0022/0023/0024 created $migrated_functions lock-and-get function(s), want 4"
migrated_shared_trust_lock="$(db_value "SELECT position('pg_advisory_xact_lock_shared(1397966915)' in pg_get_functiondef('sshca_lock_trust_and_get_ca_key(text)'::regprocedure)) > 0")"
[ "$migrated_shared_trust_lock" = "t" ] ||
  fail "forward migration 0024 did not replace the issuance trust helper with shared lock mode"
migrated_pending_indexes="$(db_value "SELECT count(*) FROM pg_indexes WHERE schemaname='public' AND indexname IN ('certificate_requests_pending_owner_idx','certificate_requests_pending_approver_idx')")"
[ "$migrated_pending_indexes" = "2" ] ||
  fail "forward migration 0019 created $migrated_pending_indexes pending-request index(es), want 2"
if [ "$(db_value "SELECT to_regclass('public.certificate_requests_expiry_idx') IS NULL")" != "t" ] ||
   [ "$(db_value "SELECT to_regclass('public.idempotency_keys_expiry_idx') IS NULL")" != "t" ]; then
  fail "forward migration 0021 did not drop the hot-insert expiry indexes"
fi
migrated_ranges="$(db_value "SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_name='audit_export_ranges'")"
[ "$migrated_ranges" = "1" ] ||
  fail "forward migration 0026 did not create audit_export_ranges"
migrated_compact_columns="$(db_value "SELECT count(*) FROM information_schema.columns WHERE table_name IN ('audit_events','idempotency_keys','audit_batches') AND column_name IN ('payload_compact','payload_encoding','export_tracked','response_compact','response_encoding','canonical_compact','canonical_encoding')")"
[ "$migrated_compact_columns" = "7" ] ||
  fail "forward migration 0026 created $migrated_compact_columns compact storage columns, want 7"
migrated_batch_idx="$(db_value "SELECT to_regclass('public.audit_events_batch_idx') IS NULL")"
[ "$migrated_batch_idx" = "t" ] ||
  fail "forward migration 0026 did not drop audit_events_batch_idx"
migrated_legacy_payloads="$(db_value "SELECT count(*) FROM audit_events WHERE payload_encoding = 0 OR payload IS NOT NULL OR payload_compact IS NULL")"
[ "$migrated_legacy_payloads" = "0" ] ||
  fail "forward migration 0026 left $migrated_legacy_payloads audit row(s) with legacy payload storage"
migrated_legacy_responses="$(db_value "SELECT count(*) FROM idempotency_keys WHERE response_encoding = 0 AND response IS NOT NULL")"
[ "$migrated_legacy_responses" = "0" ] ||
  fail "forward migration 0026 left $migrated_legacy_responses idempotency row(s) with legacy response storage"
migrated_untracked="$(db_value "SELECT count(*) FROM audit_events WHERE chain_seq > 0 AND NOT export_tracked")"
[ "$migrated_untracked" = "0" ] ||
  fail "forward migration 0026 left $migrated_untracked linked audit row(s) without export range tracking"
migrated_export_ranges="$(db_value "SELECT count(*) FROM audit_export_ranges")"
[ "$migrated_export_ranges" -ge 1 ] ||
  fail "forward migration 0026 did not backfill audit_export_ranges from legacy outbox rows"
capture_state post-upgrade
assert_state_preserved pre post-upgrade

# Verify the pre-upgrade real audit event and chain after the forward migration.
export_audit pre
verify_audit_dir pre

create_audit_request post
capture_state post-event
export_audit post-event
verify_audit_dir post-event

# --- backup restore into a scratch database (previous schema/data) ----------
compose exec -T postgres sh -c '
  export PGPASSWORD="$(cat /run/sshca-postgres/postgres-password)"
  dropdb -U sshca --if-exists --force sshca_restore
  createdb -U sshca sshca_restore
' || fail "unable to create scratch restore database"
compose exec -T postgres sh -c '
  export PGPASSWORD="$(cat /run/sshca-postgres/postgres-password)"
  psql -v ON_ERROR_STOP=1 -q -U sshca -d sshca_restore
' < "$TMP/pre-upgrade.sql" || fail "restore of pre-upgrade backup failed"

restored_chain="$(db_value "SELECT last_seq || ' ' || last_hash FROM audit_chain WHERE id=1" sshca_restore)"
restored_devices="$(db_value "SELECT count(*) FROM devices" sshca_restore)"
restored_events="$(db_value "SELECT count(*) FROM audit_events" sshca_restore)"
restored_latest="$(db_value "SELECT version FROM schema_migrations ORDER BY version DESC LIMIT 1" sshca_restore)"
restored_column="$(db_value "SELECT count(*) FROM information_schema.columns WHERE table_name='enrollment_tokens' AND column_name='created_by'" sshca_restore)"
restored_append_columns="$(db_value "SELECT count(*) FROM information_schema.columns WHERE table_name='audit_events' AND column_name IN ('append_seq','append_pos')" sshca_restore)"
restored_secondary_table="$(db_value "SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_name='certificate_request_secondary_routes'" sshca_restore)"
restored_functions="$(db_value "SELECT count(*) FROM pg_proc WHERE proname IN ('sshca_lock_and_get_idempotency','sshca_lock_and_get_audit_batch','sshca_lock_trust_and_get_ca_key','sshca_lock_device_and_get_request')" sshca_restore)"
restored_pending_indexes="$(db_value "SELECT count(*) FROM pg_indexes WHERE schemaname='public' AND indexname IN ('certificate_requests_pending_owner_idx','certificate_requests_pending_approver_idx')" sshca_restore)"
restored_ranges="$(db_value "SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_name='audit_export_ranges'" sshca_restore)"
restored_compact_columns="$(db_value "SELECT count(*) FROM information_schema.columns WHERE table_name IN ('audit_events','idempotency_keys','audit_batches') AND column_name IN ('payload_compact','payload_encoding','export_tracked','response_compact','response_encoding','canonical_compact','canonical_encoding')" sshca_restore)"
pre_chain="$(cat "$TMP/pre-chain.txt")"
pre_devices="$(cat "$TMP/pre-devices.txt")"
pre_events="$(cat "$TMP/pre-audit-events.txt")"
[ "$restored_chain" = "$pre_chain" ] || fail "restored audit chain head differs from pre-upgrade backup"
[ "$restored_devices" = "$pre_devices" ] || fail "restored device count differs from pre-upgrade backup"
[ "$restored_events" = "$pre_events" ] || fail "restored audit event count differs from pre-upgrade backup"
[ "$restored_latest" = "$fixture_version" ] ||
  fail "restored backup schema boundary is $restored_latest, want $fixture_version"
[ "$restored_column" = "1" ] || fail "restored backup unexpectedly lost the 0018 enrollment token column"
[ "$restored_append_columns" = "0" ] || fail "restored backup unexpectedly has 0019 append_seq/append_pos columns"
[ "$restored_secondary_table" = "0" ] || fail "restored backup unexpectedly has the 0020 secondary routes table"
[ "$restored_functions" = "0" ] || fail "restored backup unexpectedly has 0022/0023/0024 lock-and-get functions"
[ "$restored_pending_indexes" = "0" ] || fail "restored backup unexpectedly has 0019 pending-request indexes"
[ "$restored_ranges" = "0" ] || fail "restored backup unexpectedly has 0026 audit_export_ranges"
[ "$restored_compact_columns" = "0" ] || fail "restored backup unexpectedly has 0026 compact storage columns"
compose exec -T postgres sh -c '
  export PGPASSWORD="$(cat /run/sshca-postgres/postgres-password)"
  dropdb -U sshca --if-exists --force sshca_restore
' || fail "unable to drop scratch restore database"

# --- rollback: restore pre-upgrade backup into live DB and restart CA ------
# No prior v1.0.0 binary exists to test a previous-image rollback; this proves
# the documented backup/restore rollback path restores pre-upgrade state and the
# current image can start/migrate it forward again (post-upgrade events are
# discarded by the restore by design).
compose stop ca >/dev/null || fail "unable to stop ca before rollback restore"
compose exec -T postgres sh -c '
  export PGPASSWORD="$(cat /run/sshca-postgres/postgres-password)"
  dropdb -U sshca --if-exists --force sshca
  createdb -U sshca sshca
' || fail "unable to recreate live database for rollback restore"
compose exec -T postgres sh -c '
  export PGPASSWORD="$(cat /run/sshca-postgres/postgres-password)"
  psql -v ON_ERROR_STOP=1 -q -U sshca -d sshca
' < "$TMP/pre-upgrade.sql" || fail "restore of pre-upgrade backup into live DB failed"
compose up -d --no-build --force-recreate --no-deps ca
wait_ready /healthz ok || fail "CA /healthz failed after rollback restore"
wait_ready /readyz ready || fail "CA /readyz failed after rollback restore"
rollback_latest="$(db_value "SELECT version FROM schema_migrations ORDER BY version DESC LIMIT 1")"
[ "$rollback_latest" = "$forward_latest" ] ||
  fail "rollback restart did not apply forward migrations through $forward_latest (got $rollback_latest)"
rollback_secondary_routes="$(db_value "SELECT count(*) FROM certificate_request_secondary_routes WHERE request_id = '$pre_request_id'")"
[ "$rollback_secondary_routes" = "$pre_secondary_routes" ] ||
  fail "rollback restart backfilled $rollback_secondary_routes secondary route(s), want $pre_secondary_routes"
rollback_functions="$(db_value "SELECT count(*) FROM pg_proc WHERE proname IN ('sshca_lock_and_get_idempotency','sshca_lock_and_get_audit_batch','sshca_lock_trust_and_get_ca_key','sshca_lock_device_and_get_request')")"
[ "$rollback_functions" = "4" ] ||
  fail "rollback restart created $rollback_functions lock-and-get function(s), want 4"
rollback_shared_trust_lock="$(db_value "SELECT position('pg_advisory_xact_lock_shared(1397966915)' in pg_get_functiondef('sshca_lock_trust_and_get_ca_key(text)'::regprocedure)) > 0")"
[ "$rollback_shared_trust_lock" = "t" ] ||
  fail "rollback restart did not apply migration 0024 shared issuance trust lock"
rollback_compact="$(db_value "SELECT count(*) FROM audit_events WHERE payload_encoding = 0 OR payload IS NOT NULL OR payload_compact IS NULL")"
[ "$rollback_compact" = "0" ] ||
  fail "rollback restart did not apply 0026 compact payload backfill"
rollback_ranges="$(db_value "SELECT count(*) FROM audit_export_ranges")"
[ "$rollback_ranges" -ge 1 ] ||
  fail "rollback restart did not backfill audit_export_ranges"
capture_state rollback
assert_state_preserved pre rollback
export_audit rollback
verify_audit_dir rollback

echo "upgrade-rollback smoke checks complete"
