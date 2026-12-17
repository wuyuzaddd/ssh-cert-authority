#!/usr/bin/env bash
# S13/T155 upgrade and rollback smoke for the Compose integration stack.
#
# What it verifies on an isolated fresh compose project:
#   1. zero-to-deploy start, readiness, enrollment and a real CA-originated
#      REQUEST_RECEIVED audit event via POST /v1/certificates;
#   2. local Postgres pg_dump backup (0600, never on NAS/in repo);
#   3. "upgrade": rebuild/recreate the CA on the existing Postgres/secret
#      volumes preserving device identity, bundle/KRL and audit-chain head,
#      then create a second audit event and independently verify the exported
#      chain offline with ca-audit-verify / ca-audit-export -action verify;
#   4. "rollback": retag/recreate the previous CA image on the same volumes and
#      verify state/audit-chain head remain intact and the old image runs;
#   5. restore the pre-upgrade dump into a scratch database and compare
#      device count + audit-chain head with the pre-upgrade snapshot.
#
# It intentionally does NOT claim verification of arbitrary schema downgrade
# or production KMS/HSM key swap. Same-schema image rollback + backup/restore
# only; docs/deployment.md documents the limits (no automatic rollback).
#
# All generated keys/tokens/exports/backups stay in a 0700 temporary directory
# removed on exit; no token or DB dump is printed. The isolated project,
# volumes and previous image tag are removed unless SSHCA_COMPOSE_KEEP=1.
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
mkdir -p "$TMP/export"
chmod 700 "$TMP/export"

compose() {
  docker compose -p "$PROJECT" -f "$COMPOSE_FILE" "$@"
}

fail() {
  echo "upgrade-rollback smoke: $*" >&2
  exit 1
}

cleanup_stack() {
  if [ "${SSHCA_COMPOSE_KEEP:-0}" = "1" ]; then
    echo "upgrade-rollback smoke: SSHCA_COMPOSE_KEEP=1, keeping project $PROJECT" >&2
    return 0
  fi
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  docker image rm sshca-compose-ca:previous >/dev/null 2>&1 || true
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
}

db_value() {
  local sql="$1" db="${2:-sshca}"
  compose exec -T -e "SQL=$sql" -e "DB=$db" postgres sh -c '
    export PGPASSWORD="$(cat /run/sshca-postgres/postgres-password)"
    psql -U sshca -d "$DB" -tAc "$SQL"
  ' | tr -d '\r' | sed '/^[[:space:]]*$/d' | head -n 1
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
  local db_password dsn
  db_password="$(compose exec -T postgres sh -c 'cat /run/sshca-postgres/postgres-password' | tr -d '\r\n')" ||
    fail "unable to read Postgres password for audit export"
  [ -n "$db_password" ] || fail "empty Postgres password for audit export"
  dsn="postgres://sshca:${db_password}@postgres:5432/sshca?sslmode=disable"
  unset db_password
  compose run --rm --no-deps -T --user "$(id -u):$(id -g)" \
    -e "SSHCA_DATABASE_URL=$dsn" --volume "$TMP/export:/export" \
    ca ca-audit-export -action export -dir /export -limit 1000 \
    > "$TMP/export-$label.txt" ||
    fail "ca-audit-export failed ($label)"
  unset dsn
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

  if ! python3 - "$TMP/export/manifest.jsonl" "$TMP/final-meta-$label.txt" <<'PY'
import json
import sys
entries = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
assert entries, "export manifest is empty"
last = entries[-1]
with open(sys.argv[2], "w", encoding="utf-8") as f:
    f.write("%s %d %s\n" % (last["file_name"], last["start_seq"], last["prev_record_hash"]))
PY
  then
    fail "unable to read export manifest ($label)"
  fi
  read -r final_file final_start_seq final_start_hash < "$TMP/final-meta-$label.txt"
  compose run --rm --no-deps -T --volume "$TMP/export:/export" \
    -e "FINAL_FILE=$final_file" \
    -e "FINAL_START_SEQ=$final_start_seq" \
    -e "FINAL_START_HASH=$final_start_hash" \
    -e "HEAD_SEQ=$head_seq" \
    -e "HEAD_HASH=$head_hash" \
    ca sh -c '
      set -eu
      ca-audit-export -action verify -dir /export \
        -start-seq 1 -start-hash 0000000000000000000000000000000000000000000000000000000000000000 \
        -expect-head-seq "$HEAD_SEQ" -expect-head-hash "$HEAD_HASH"
      ca-audit-verify -input "/export/$FINAL_FILE" \
        -start-seq "$FINAL_START_SEQ" -start-hash "$FINAL_START_HASH" \
        -expect-head-seq "$HEAD_SEQ" -expect-head-hash "$HEAD_HASH"
    ' >/dev/null || fail "offline audit chain verification failed ($label)"
}

# --- pre-upgrade state, real audit event, backup ---------------------------
create_audit_request pre
capture_state pre
export_audit pre
verify_audit_dir pre

compose exec -T postgres sh -c '
  export PGPASSWORD="$(cat /run/sshca-postgres/postgres-password)"
  pg_dump -U sshca -d sshca
' > "$TMP/pre-upgrade.sql" || fail "pg_dump backup failed"
chmod 600 "$TMP/pre-upgrade.sql"
[ -s "$TMP/pre-upgrade.sql" ] || fail "pg_dump backup is empty"

previous_image_id="$(docker image inspect -f '{{.Id}}' sshca-compose-ca:local)" ||
  fail "unable to inspect built CA image"
docker tag sshca-compose-ca:local sshca-compose-ca:previous ||
  fail "unable to tag previous CA image"

# --- upgrade: rebuild/recreate CA on existing volumes ----------------------
compose build ca
compose up -d --no-build
compose up -d --force-recreate --no-deps ca
wait_ready /healthz ok || fail "CA /healthz failed after upgrade"
wait_ready /readyz ready || fail "CA /readyz failed after upgrade"
capture_state post-upgrade
assert_state_preserved pre post-upgrade

create_audit_request post
capture_state post-event
export_audit post
verify_audit_dir post-event

# --- rollback: previous CA image on the same schema-compatible state -------
docker tag sshca-compose-ca:previous sshca-compose-ca:local ||
  fail "unable to retag previous CA image for rollback"
compose up -d --no-build --force-recreate --no-deps ca
wait_ready /healthz ok || fail "CA /healthz failed after rollback"
wait_ready /readyz ready || fail "CA /readyz failed after rollback"
rollback_image_id="$(docker image inspect -f '{{.Id}}' sshca-compose-ca:local)" ||
  fail "unable to inspect rolled-back CA image"
[ "$rollback_image_id" = "$previous_image_id" ] ||
  fail "rollback CA image id $rollback_image_id != previous $previous_image_id"
capture_state post-rollback
assert_state_preserved post-event post-rollback

# --- backup restore into a scratch database --------------------------------
compose exec -T postgres sh -c '
  export PGPASSWORD="$(cat /run/sshca-postgres/postgres-password)"
  dropdb -U sshca --if-exists sshca_restore
  createdb -U sshca sshca_restore
' || fail "unable to create scratch restore database"
compose exec -T postgres sh -c '
  export PGPASSWORD="$(cat /run/sshca-postgres/postgres-password)"
  psql -v ON_ERROR_STOP=1 -q -U sshca -d sshca_restore
' < "$TMP/pre-upgrade.sql" || fail "restore of pre-upgrade backup failed"

restored_chain="$(db_value "SELECT last_seq || ' ' || last_hash FROM audit_chain WHERE id=1" sshca_restore)"
restored_devices="$(db_value "SELECT count(*) FROM devices" sshca_restore)"
restored_events="$(db_value "SELECT count(*) FROM audit_events" sshca_restore)"
pre_chain="$(cat "$TMP/pre-chain.txt")"
pre_devices="$(cat "$TMP/pre-devices.txt")"
pre_events="$(cat "$TMP/pre-audit-events.txt")"
[ "$restored_chain" = "$pre_chain" ] || fail "restored audit chain head differs from pre-upgrade backup"
[ "$restored_devices" = "$pre_devices" ] || fail "restored device count differs from pre-upgrade backup"
[ "$restored_events" = "$pre_events" ] || fail "restored audit event count differs from pre-upgrade backup"
compose exec -T postgres sh -c '
  export PGPASSWORD="$(cat /run/sshca-postgres/postgres-password)"
  dropdb -U sshca sshca_restore
' || fail "unable to drop scratch restore database"

echo "upgrade-rollback smoke checks complete"
