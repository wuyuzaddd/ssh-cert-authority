#!/usr/bin/env bash
# T153 audit hash-chain, WORM JSONL export and offline verifier E2E on the real
# S13 compose stack.
#
# The script starts an isolated T148 compose project (real CA + Postgres +
# mock OpenBao/IdP + Target sshd), enrolls a device over HTTPS, creates a real
# CA-originated audit event, uploads a signed device batch containing
# BreakGlass activation success/failure and timing-invalid per-event rejections,
# replays the batch idempotently, exports the chain with ca-audit-export to a
# local temporary directory (never Postgres/WAL on NAS), independently checks
# header/manifest/sidecar/membership/rejected_event_ids/record hash, and runs
# the offline verifier commands including fail-closed tamper cases.
#
# All generated keys/tokens/export files live in a 0700 temporary directory
# that is removed on exit; compose containers/volumes are removed on success,
# failure and interrupt unless SSHCA_COMPOSE_KEEP=1 is set for post-debugging.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE_FILE="$ROOT/compose.yaml"
PROJECT="${SSHCA_COMPOSE_PROJECT:-sshca-s13-audit-$$}"

if [ ! -f "$COMPOSE_FILE" ]; then
  echo "audit export e2e: missing $COMPOSE_FILE" >&2
  exit 1
fi

if [ -z "${SSHCA_CONTRACT_DIR:-}" ]; then
  SSHCA_CONTRACT_DIR="$(cd "$ROOT/.." && pwd)/sshCA-center"
fi
if [ ! -f "$SSHCA_CONTRACT_DIR/models/go/go.mod" ]; then
  echo "audit export e2e: contract checkout not found at $SSHCA_CONTRACT_DIR (set SSHCA_CONTRACT_DIR)" >&2
  exit 1
fi
SSHCA_CONTRACT_DIR="$(cd "$SSHCA_CONTRACT_DIR" && pwd)"
export SSHCA_CONTRACT_DIR

for bin in docker curl openssl python3; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    echo "audit export e2e: required host tool '$bin' is not installed" >&2
    exit 1
  fi
done

if ! python3 "$ROOT/scripts/check_contract_pin.py" --contract-dir "$SSHCA_CONTRACT_DIR"; then
  echo "audit export e2e: contract checkout at $SSHCA_CONTRACT_DIR does not match the CI-pinned tag" >&2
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
  echo "audit export e2e: failed to allocate five distinct loopback ports" >&2
  exit 1
fi
: "${SSHCA_COMPOSE_CA_PORT:=${ports[0]}}"
: "${SSHCA_COMPOSE_PG_PORT:=${ports[1]}}"
: "${SSHCA_COMPOSE_OPENBAO_PORT:=${ports[2]}}"
: "${SSHCA_COMPOSE_IDP_PORT:=${ports[3]}}"
: "${SSHCA_COMPOSE_SSH_PORT:=${ports[4]}}"
export SSHCA_COMPOSE_CA_PORT SSHCA_COMPOSE_PG_PORT SSHCA_COMPOSE_OPENBAO_PORT \
  SSHCA_COMPOSE_IDP_PORT SSHCA_COMPOSE_SSH_PORT

TMP="$(mktemp -d "${TMPDIR:-/tmp}/sshca-audit-e2e.XXXXXX")"
chmod 700 "$TMP"

compose() {
  docker compose -p "$PROJECT" -f "$COMPOSE_FILE" "$@"
}

cleanup_stack() {
  if [ "${SSHCA_COMPOSE_KEEP:-0}" = "1" ]; then
    echo "audit export e2e: SSHCA_COMPOSE_KEEP=1, keeping project $PROJECT" >&2
    return 0
  fi
  compose down -v --remove-orphans >/dev/null 2>&1 || true
}

dump_diagnostics() {
  echo "audit export e2e: FAILED, collecting diagnostics for project $PROJECT" >&2
  compose ps -a >&2 || true
  compose logs --no-color --tail=200 ca-init ca-bootstrap postgres mock-openbao mock-idp ca >&2 || true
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
    echo "audit export e2e passed (project $PROJECT)"
  fi
  exit "$status"
}
trap on_exit EXIT
trap 'exit 130' INT TERM

fail() {
  echo "audit export e2e: $*" >&2
  exit 1
}

compose up -d --build

compose cp ca:/run/sshca/server-ca.pem "$TMP/server-ca.pem" >/dev/null 2>&1 ||
  fail "unable to copy server-ca.pem from the ca container"
chmod 600 "$TMP/server-ca.pem"

wait_ready() {
  local path="$1" want="$2" deadline=$((SECONDS + 120))
  while [ "$SECONDS" -lt "$deadline" ]; do
    local out
    if out="$(curl -fsS --max-time 3 --cacert "$TMP/server-ca.pem" "https://127.0.0.1:${SSHCA_COMPOSE_CA_PORT}${path}" 2>/dev/null)" &&
      [ "$out" = "$want" ]; then
      return 0
    fi
    sleep 1
  done
  return 1
}

wait_ready /healthz ok || fail "CA /healthz did not become ok"
wait_ready /readyz ready || fail "CA /readyz did not become ready"

device_uuid="d1530000-0000-4000-8000-000000000001"
subject_uuid="a1530000-0000-4000-8000-000000000001"
subject_account="audit-e2e@corp.example.com"
mkdir -p "$TMP/keys" "$TMP/export" "$TMP/tamper"
chmod 700 "$TMP/keys" "$TMP/export" "$TMP/tamper"

# T147 bootstrap CLI issues one-time enrollment token; stdout is captured to a
# 0600 file and the plaintext is never printed.
token_err="$TMP/token-issue.err"
if ! token_output="$(compose run --rm --no-deps -T ca ca-admin enrollment-token issue \
  --device-uuid "$device_uuid" \
  --client-type LINUX_GUI \
  --subject-uuid "$subject_uuid" \
  --subject-account "$subject_account" \
  --subject-type HUMAN \
  --ttl 1h \
  --actor audit-export-e2e 2>"$token_err")"; then
  sed -n '1,120p' "$token_err" >&2 || true
  fail "ca-admin enrollment-token issue failed"
fi
enroll_token="$(printf '%s\n' "$token_output" | sed -n 's/^token: //p')"
unset token_output
[ -n "$enroll_token" ] || fail "ca-admin did not print a one-time enrollment token"
printf '%s\n' "$enroll_token" > "$TMP/enroll-token"
chmod 600 "$TMP/enroll-token"
unset enroll_token

# Generate an Ed25519 device key + PKCS#10 CSR. The same key signs the audit
# batch below.
openssl genpkey -algorithm ED25519 -out "$TMP/device-key.pem" 2>/dev/null ||
  fail "unable to generate device Ed25519 key"
chmod 600 "$TMP/device-key.pem"
openssl req -new -key "$TMP/device-key.pem" -out "$TMP/device.csr.pem" \
  -subj "/CN=audit-e2e-device" 2>/dev/null || fail "unable to generate device CSR"
openssl pkey -in "$TMP/device-key.pem" -pubout -out "$TMP/keys/$device_uuid.pem" 2>/dev/null ||
  fail "unable to export device public key"
chmod 600 "$TMP/keys/$device_uuid.pem"

python3 - "$TMP/device.csr.pem" "$TMP/enroll.json" "$device_uuid" "$subject_uuid" "$subject_account" <<'PY'
import json
import sys

csr = open(sys.argv[1], encoding="utf-8").read()
body = {
    "device_uuid": sys.argv[3],
    "hostname": "audit-e2e-device",
    "platform": "LINUX",
    "client_type": "LINUX_GUI",
    "subject_uuid": sys.argv[4],
    "subject_account": sys.argv[5],
    "csr_pem": csr,
}
with open(sys.argv[2], "w", encoding="utf-8") as f:
    json.dump(body, f)
PY
chmod 600 "$TMP/enroll.json"
printf 'Authorization: Bearer ' > "$TMP/enroll-auth"
cat "$TMP/enroll-token" >> "$TMP/enroll-auth"
chmod 600 "$TMP/enroll-auth"
rm -f "$TMP/enroll-token"

enroll_status="$(curl -sS --max-time 15 \
  --cacert "$TMP/server-ca.pem" \
  -o "$TMP/enroll-response.json" \
  -w '%{http_code}' \
  -X POST "https://127.0.0.1:${SSHCA_COMPOSE_CA_PORT}/v1/devices/enroll" \
  -H @"$TMP/enroll-auth" \
  -H "Idempotency-Key: audit-e2e-enroll-1" \
  -H "Content-Type: application/json" \
  --data-binary @"$TMP/enroll.json")" || fail "device enrollment request failed"
rm -f "$TMP/enroll-auth" "$TMP/enroll.json"
if [ "$enroll_status" != "201" ]; then
  sed -n '1,80p' "$TMP/enroll-response.json" >&2 || true
  fail "device enrollment returned HTTP $enroll_status, want 201"
fi

python3 - "$TMP/enroll-response.json" "$TMP/device-cert.pem" "$TMP/device-ca.pem" \
  "$TMP/device-auth" "$device_uuid" <<'PY'
import json
import sys

response = json.load(open(sys.argv[1], encoding="utf-8"))
assert response.get("device_uuid") == sys.argv[5], response
assert response.get("client_type") == "LINUX_GUI", response
assert response.get("approval_capable") is True, response
cert = response.get("mtls_certificate_pem") or ""
assert "BEGIN CERTIFICATE" in cert, "missing mTLS certificate"
assert response.get("device_token"), "missing device token"
chain = response.get("mtls_ca_chain_pem") or []
with open(sys.argv[2], "w", encoding="utf-8") as f:
    f.write(cert)
with open(sys.argv[3], "w", encoding="utf-8") as f:
    f.write("".join(chain))
with open(sys.argv[4], "w", encoding="utf-8") as f:
    f.write("Authorization: Bearer %s\n" % response["device_token"])
PY
chmod 600 "$TMP/device-cert.pem" "$TMP/device-ca.pem" "$TMP/device-auth"

# 1. Create a real CA-originated REQUEST_RECEIVED audit event through the HTTPS
# certificate create endpoint.
python3 - "$TMP/ca-request.json" "$device_uuid" "$subject_uuid" "$subject_account" <<'PY'
import json
import sys

body = {
    "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFUEKYtKIbnZAfHzv1NPWoJwq9grjDpDKUGC1A0370Zg audit-e2e@host",
    "ttl_seconds": 300,
    "principals": ["alice"],
    "audit": {
        "ConnectionMode": "DIRECT",
        "Subject_UUID": sys.argv[3],
        "Subject_Account": sys.argv[4],
        "Subject_Type": "HUMAN",
        "Initiator_UUID": sys.argv[2],
        "Initiator_Hostname": "audit-e2e-device",
        "Initiator_IP": "10.10.20.15",
        "Initiator_Platform": "LINUX",
        "Target_UUID": "33333333-3333-4333-8333-333333333333",
        "Target_Hostname": "prod-db-01",
        "Target_IP": "10.0.30.8",
        "App_Context": "ssh",
        "App_Context_Source": "DECLARED",
    },
}
with open(sys.argv[1], "w", encoding="utf-8") as f:
    json.dump(body, f)
PY
chmod 600 "$TMP/ca-request.json"

create_status="$(curl -sS --max-time 15 \
  --cacert "$TMP/server-ca.pem" \
  --cert "$TMP/device-cert.pem" \
  --key "$TMP/device-key.pem" \
  -o "$TMP/ca-request-response.json" \
  -w '%{http_code}' \
  -X POST "https://127.0.0.1:${SSHCA_COMPOSE_CA_PORT}/v1/certificates" \
  -H @"$TMP/device-auth" \
  -H "Idempotency-Key: audit-e2e-ca-create-1" \
  -H "Content-Type: application/json" \
  --data-binary @"$TMP/ca-request.json")" || fail "CA certificate request failed"
if [ "$create_status" != "202" ]; then
  sed -n '1,100p' "$TMP/ca-request-response.json" >&2 || true
  fail "CA certificate request returned HTTP $create_status, want 202"
fi

# 2. Build and sign a device audit batch: BreakGlass activation SUCCEEDED and
# FAILED, a REQUEST_RECEIVED event, and two timing-invalid activations that the
# CA must reject per event (VALIDATION_FAILED) without failing the whole batch.
batch_id="b1530000-0000-4000-8000-000000000001"
python3 - "$TMP/batch-canonical.json" "$TMP/batch-body.json" "$TMP/batch-meta.json" \
  "$batch_id" "$device_uuid" <<'PY'
import json
import sys

batch_id = sys.argv[4]
device_uuid = sys.argv[5]
sent_at = "2026-12-15T06:45:00Z"


def base(event_id, request_id, event_time, recorded_at):
    return {
        "SchemaVersion": "1.0",
        "EventID": event_id,
        "RequestID": request_id,
        "EventType": "REQUEST_RECEIVED",
        "EventTime": event_time,
        "RecordedAt": recorded_at,
        "ConnectionMode": "DIRECT",
        "Subject_UUID": "a0000000-0000-4000-8000-000000000001",
        "Subject_Account": "alice@example.com",
        "Subject_Type": "HUMAN",
        "Initiator_UUID": "c0000000-0000-4000-8000-000000000001",
        "Initiator_Hostname": "cli-alice",
        "Initiator_IP": "10.0.0.10",
        "Target_UUID": "80000000-0000-4000-8000-000000000001",
        "Target_Hostname": "prod-db",
        "Target_IP": "10.0.0.20",
        "App_Context": "ssh",
        "App_Context_Source": "DECLARED",
        "Principals": ["alice"],
        "TTL_Seconds": 300,
        "Request_Origin": "CLI",
    }


def activation(event_id, request_id, result, event_time, recorded_at):
    event = base(event_id, request_id, event_time, recorded_at)
    event.update({
        "EventType": "BREAK_GLASS_ACTIVATION",
        "Request_Origin": "BREAK_GLASS",
        "Certificate_Purpose": "BREAK_GLASS_CACHE",
        "PublicKey_Fingerprint_SHA256": "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
        "Break_Glass_Entitlement_ID": "bge-2026-12-15-001",
        "Cached_Certificate_Serial": "1844674407370955162",
        "Activation_Result": result,
        "Activation_Mode": "OFFLINE",
        "Activation_Reason": "Primary CA outage; emergency maintenance access",
    })
    if result == "SUCCEEDED":
        event.update({
            "Reauthenticated": True,
            "Explicit_Confirmed": True,
            "Reauth_Method": "WINDOWS_HELLO",
        })
    else:
        event.update({
            "Failure_Reason": "Local re-authentication failed",
            "Reauthenticated": False,
            "Explicit_Confirmed": False,
        })
    return event


valid_success = "e1530000-0000-4000-8000-000000000001"
invalid_event_time = "e1530000-0000-4000-8000-000000000002"
plain_accepted = "e1530000-0000-4000-8000-000000000003"
invalid_recorded_at = "e1530000-0000-4000-8000-000000000004"
valid_failed = "e1530000-0000-4000-8000-000000000005"
events = [
    activation(valid_success, "71530000-0000-4000-8000-000000000001", "SUCCEEDED",
               "2026-12-15T06:30:00Z", "2026-12-15T06:30:05Z"),
    activation(invalid_event_time, "71530000-0000-4000-8000-000000000002", "SUCCEEDED",
               "2026-12-15T06:31:00Z", "2026-12-15T06:30:05Z"),
    base(plain_accepted, "71530000-0000-4000-8000-000000000003",
         "2026-12-15T06:30:10Z", "2026-12-15T06:30:11Z"),
    activation(invalid_recorded_at, "71530000-0000-4000-8000-000000000004", "FAILED",
               "2026-12-15T06:46:00Z", "2026-12-15T06:46:05Z"),
    activation(valid_failed, "71530000-0000-4000-8000-000000000005", "FAILED",
               "2026-12-15T06:30:12Z", "2026-12-15T06:30:14Z"),
]
payload = {
    "batch_id": batch_id,
    "device_uuid": device_uuid,
    "sent_at": sent_at,
    "events": events,
}
canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
with open(sys.argv[1], "wb") as f:
    f.write(canonical)
with open(sys.argv[2], "w", encoding="utf-8") as f:
    json.dump(payload, f, separators=(",", ":"), ensure_ascii=False)
with open(sys.argv[3], "w", encoding="utf-8") as f:
    json.dump({
        "batch_id": batch_id,
        "device_uuid": device_uuid,
        "sent_at": sent_at,
        "accepted_ids": [valid_success, plain_accepted, valid_failed],
        "rejected_ids": [invalid_event_time, invalid_recorded_at],
        "valid_success": valid_success,
        "valid_failed": valid_failed,
        "plain_accepted": plain_accepted,
    }, f)
PY

openssl pkeyutl -sign -inkey "$TMP/device-key.pem" -rawin \
  -in "$TMP/batch-canonical.json" -out "$TMP/batch.sig" 2>/dev/null ||
  fail "unable to sign audit batch canonical bytes"

python3 - "$TMP/batch-body.json" "$TMP/batch-canonical.json" "$TMP/batch.sig" "$TMP/batch.json" <<'PY'
import base64
import hashlib
import json
import sys

body = json.load(open(sys.argv[1], encoding="utf-8"))
canonical = open(sys.argv[2], "rb").read()
signature = open(sys.argv[3], "rb").read()
body["signature"] = {
    "algorithm": "ED25519",
    "key_id": body["device_uuid"],
    "signature": base64.b64encode(signature).decode("ascii"),
    "signed_at": body["sent_at"],
    "batch_hash": hashlib.sha256(canonical).hexdigest(),
}
with open(sys.argv[4], "w", encoding="utf-8") as f:
    json.dump(body, f, separators=(",", ":"), ensure_ascii=False)
PY
chmod 600 "$TMP/batch.json"

post_batch() {
  local output="$1" status
  status="$(curl -sS --max-time 30 \
    --cacert "$TMP/server-ca.pem" \
    --cert "$TMP/device-cert.pem" \
    --key "$TMP/device-key.pem" \
    -o "$output" \
    -w '%{http_code}' \
    -X POST "https://127.0.0.1:${SSHCA_COMPOSE_CA_PORT}/v1/audit/events" \
    -H @"$TMP/device-auth" \
    -H "Idempotency-Key: audit-e2e-batch-1" \
    -H "Content-Type: application/json" \
    --data-binary @"$TMP/batch.json")" || fail "audit batch upload failed"
  if [ "$status" != "202" ]; then
    sed -n '1,100p' "$output" >&2 || true
    fail "audit batch upload returned HTTP $status, want 202"
  fi
}

post_batch "$TMP/receipt.json"
python3 - "$TMP/receipt.json" "$TMP/batch-meta.json" <<'PY'
import json
import sys

receipt = json.load(open(sys.argv[1], encoding="utf-8"))
meta = json.load(open(sys.argv[2], encoding="utf-8"))
assert receipt["batch_id"] == meta["batch_id"], receipt
assert receipt["accepted"] == 3 and receipt.get("duplicates", 0) == 0, receipt
rejected = receipt.get("rejected") or []
assert len(rejected) == 2, receipt
assert [r["event_id"] for r in rejected] == meta["rejected_ids"], rejected
assert all(r["code"] == "VALIDATION_FAILED" for r in rejected), rejected
assert any("EventTime" in r["message"] for r in rejected), rejected
assert any("sent_at" in r["message"] for r in rejected), rejected
PY

# Exact canonical replay returns the same receipt and does not append events.
post_batch "$TMP/receipt-replay.json"
python3 - "$TMP/receipt.json" "$TMP/receipt-replay.json" <<'PY'
import json
import sys

first = json.load(open(sys.argv[1], encoding="utf-8"))
replay = json.load(open(sys.argv[2], encoding="utf-8"))
assert first == replay, (first, replay)
PY

# 3. A second CA-originated event after the batch exercises cross-file ordering
# between CA anchor files and device batch files.
create_status="$(curl -sS --max-time 15 \
  --cacert "$TMP/server-ca.pem" \
  --cert "$TMP/device-cert.pem" \
  --key "$TMP/device-key.pem" \
  -o "$TMP/ca-request-response-2.json" \
  -w '%{http_code}' \
  -X POST "https://127.0.0.1:${SSHCA_COMPOSE_CA_PORT}/v1/certificates" \
  -H @"$TMP/device-auth" \
  -H "Idempotency-Key: audit-e2e-ca-create-2" \
  -H "Content-Type: application/json" \
  --data-binary @"$TMP/ca-request.json")" || fail "second CA certificate request failed"
if [ "$create_status" != "202" ]; then
  sed -n '1,100p' "$TMP/ca-request-response-2.json" >&2 || true
  fail "second CA certificate request returned HTTP $create_status, want 202"
fi

# 4. Export the chain to a local temporary WORM directory and record the real
# persisted DB chain head as the independent expected head. The one-shot export
# runs as the invoking host UID/GID so the 0600 WORM files it creates in the bind
# mount stay host-owned and readable by the host-side Python verifier (CI runs
# as a non-root host user). ca-entrypoint.sh runs without the root-only runtime
# secrets because the DB DSN is passed explicitly instead.
postgres_password="$(compose exec -T postgres sh -c 'cat /run/sshca-postgres/postgres-password')" ||
  fail "unable to read Postgres password for ca-audit-export"
export SSHCA_DATABASE_URL="postgres://sshca:${postgres_password}@postgres:5432/sshca?sslmode=disable"
unset postgres_password
compose run --rm --no-deps -T \
  --user "$(id -u):$(id -g)" \
  -e SSHCA_DATABASE_URL \
  --volume "$TMP/export:/export" \
  ca ca-audit-export -action export -dir /export -limit 100 >"$TMP/export-result.txt" ||
  fail "ca-audit-export failed"
unset SSHCA_DATABASE_URL
cat "$TMP/export-result.txt"
grep -Eq 'exported=5 failed=0' "$TMP/export-result.txt" ||
  fail "export did not report exported=5 failed=0"

head_pair="$(compose exec -T postgres sh -c 'export PGPASSWORD="$(cat /run/sshca-postgres/postgres-password)"; psql -U sshca -d sshca -tAc "SELECT last_seq || '\'' '\'' || last_hash FROM audit_chain WHERE id=1"')" ||
  fail "unable to read audit_chain head from Postgres"
head_pair="$(printf '%s' "$head_pair" | tr -d '\r\n' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
head_seq="${head_pair%% *}"
head_hash="${head_pair##* }"
[ "$head_seq" = "5" ] || fail "audit_chain last_seq=$head_seq, want 5"
if ! printf '%s' "$head_hash" | grep -Eq '^[0-9a-f]{64}$'; then
  fail "audit_chain last_hash is not 64 lowercase hex: $head_hash"
fi

# Independent host-side structural and hash-chain verification of the export.
python3 - "$TMP/export" "$TMP/batch-canonical.json" "$TMP/batch-meta.json" "$head_seq" "$head_hash" "$TMP/tamper" "$TMP/final-file.txt" "$TMP/batch-anchor.txt" "$TMP/final-anchor.txt" <<'PY'
import base64
import hashlib
import json
import os
import sys

export_dir, canonical_path, meta_path = sys.argv[1], sys.argv[2], sys.argv[3]
head_seq, head_hash = int(sys.argv[4]), sys.argv[5]
tamper_dir, final_file_path = sys.argv[6], sys.argv[7]
meta = json.load(open(meta_path, encoding="utf-8"))
canonical = open(canonical_path, "rb").read()

manifest_path = os.path.join(export_dir, "manifest.jsonl")
entries = [json.loads(line) for line in open(manifest_path, encoding="utf-8") if line.strip()]
assert len(entries) == 3, entries
assert [(e["source"], e["start_seq"], e["end_seq"], e["event_count"]) for e in entries] == [
    ("CA", 1, 1, 1),
    ("DEVICE", 2, 4, 3),
    ("CA", 5, 5, 1),
], entries
assert entries[1]["batch_id"] == meta["batch_id"], entries[1]
assert entries[0]["prev_record_hash"] == "0" * 64
assert entries[1]["prev_record_hash"] == entries[0]["head_hash"]
assert entries[2]["prev_record_hash"] == entries[1]["head_hash"]
assert entries[2]["head_hash"] == head_hash
assert entries[2]["end_seq"] == head_seq
assert [e["start_seq"] for e in entries] == sorted(e["start_seq"] for e in entries)

prev = "0" * 64
seq = 1
batch_events = []
for entry in entries:
    path = os.path.join(export_dir, entry["file_name"])
    body = open(path, "rb").read()
    checksum = hashlib.sha256(body).hexdigest()
    assert checksum == entry["sha256"], (entry, checksum)
    sidecar = open(path + ".sha256", encoding="utf-8").read().split()
    assert sidecar[0] == checksum, sidecar
    lines = body.decode("utf-8").splitlines()
    header = json.loads(lines[0])
    records = [json.loads(line) for line in lines[1:] if line]
    assert header["format_version"] == 1, header
    assert header["start_seq"] == seq and header["prev_record_hash"] == prev, (header, seq, prev)
    assert header["event_count"] == len(records), (header, len(records))
    assert header["end_seq"] - header["start_seq"] + 1 == len(records), header
    for field in ("format_version", "source", "start_seq", "end_seq",
                  "prev_record_hash", "head_hash", "event_count"):
        expected = entry[field]
        assert header[field] == expected, (field, header[field], expected)
    if header["source"] == "DEVICE":
        assert header["record_type"] == "batch_header", header
        assert header["batch_id"] == meta["batch_id"], header
        assert header["device_uuid"] == meta["device_uuid"], header
        assert entry.get("batch_id") == meta["batch_id"], entry
        assert entry.get("device_uuid") == meta["device_uuid"], entry
        assert base64.b64decode(header["canonical_bytes"]) == canonical, "canonical_bytes mismatch"
        assert header["batch_hash"] == hashlib.sha256(canonical).hexdigest(), header
        assert header["signature"]["batch_hash"] == header["batch_hash"], header
        assert header["signature"]["key_id"] == header["device_uuid"], header
        assert header["rejected_event_ids"] == meta["rejected_ids"], header
        assert "canonical_bytes" not in lines[1], "event line repeated canonical bytes"
    else:
        assert header["record_type"] == "anchor_header", header
        assert header["source"] == "CA", header
        assert "signature" not in header and "canonical_bytes" not in header, header
    event_prev = prev
    for index, record in enumerate(records):
        assert record["chain_seq"] == seq + index, record
        assert record["prev_record_hash"] == event_prev, record
        event = record["event"]
        assert event["Prev_Record_Hash"] == event_prev, event
        assert event["Record_Hash"] == record["record_hash"], event
        preimage = dict(event)
        preimage.pop("Record_Hash", None)
        preimage["Prev_Record_Hash"] = event_prev
        raw = json.dumps(preimage, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        want_hash = hashlib.sha256(raw).hexdigest()
        assert record["record_hash"] == want_hash, (index, record, want_hash)
        event_prev = record["record_hash"]
        if header["source"] == "DEVICE":
            assert record["batch_id"] == meta["batch_id"], record
            batch_events.append(event)
    assert header["head_hash"] == event_prev, header
    prev = event_prev
    seq = header["end_seq"] + 1

assert seq - 1 == head_seq and prev == head_hash, (seq, prev, head_seq, head_hash)
event_ids = [e["EventID"] for e in batch_events]
assert event_ids == meta["accepted_ids"], event_ids
assert meta["rejected_ids"][0] not in event_ids and meta["rejected_ids"][1] not in event_ids
for event in batch_events:
    if event["EventType"] != "BREAK_GLASS_ACTIVATION":
        continue
    for key in ("Activation_Mode", "Activation_Reason", "Activation_Result",
                "Break_Glass_Entitlement_ID", "Cached_Certificate_Serial",
                "Explicit_Confirmed", "Reauthenticated"):
        assert key in event, (key, event)
    if event["Activation_Result"] == "SUCCEEDED":
        assert event["Reauth_Method"] == "WINDOWS_HELLO", event
        assert event["Reauthenticated"] is True and event["Explicit_Confirmed"] is True, event
    else:
        assert event["Failure_Reason"] == "Local re-authentication failed", event
        assert event["Reauthenticated"] is False and event["Explicit_Confirmed"] is False, event

with open(final_file_path, "w", encoding="utf-8") as f:
    f.write(entries[-1]["file_name"])

# Prepare fail-closed tamper artifacts for the offline verifier container.
batch_entry = entries[1]
with open(sys.argv[8], "w", encoding="utf-8") as f:
    f.write("%d %s\n" % (batch_entry["start_seq"], batch_entry["prev_record_hash"]))
with open(sys.argv[9], "w", encoding="utf-8") as f:
    f.write("%d %s\n" % (entries[-1]["start_seq"], entries[-1]["prev_record_hash"]))
batch_path = os.path.join(export_dir, batch_entry["file_name"])
lines = open(batch_path, encoding="utf-8").read().splitlines()
header_line, record_lines = lines[0], lines[1:]
record_lines = [line for line in record_lines if line]
header = json.loads(header_line)
records = [json.loads(line) for line in record_lines]

payload_tampered = [dict(r) for r in records]
payload_tampered[0] = dict(payload_tampered[0])
event0 = dict(payload_tampered[0]["event"])
event0["Activation_Reason"] = "tampered activation reason"
payload_tampered[0]["event"] = event0
with open(os.path.join(tamper_dir, "payload-tamper.jsonl"), "w", encoding="utf-8") as f:
    f.write(header_line + "\n")
    for record in payload_tampered:
        f.write(json.dumps(record, separators=(",", ":"), ensure_ascii=False) + "\n")

rejected_tampered = dict(header)
rejected_tampered["rejected_event_ids"] = [meta["rejected_ids"][0]]
with open(os.path.join(tamper_dir, "rejected-tamper.jsonl"), "w", encoding="utf-8") as f:
    f.write(json.dumps(rejected_tampered, separators=(",", ":"), ensure_ascii=False) + "\n")
    for record in records:
        f.write(json.dumps(record, separators=(",", ":"), ensure_ascii=False) + "\n")

signature_tampered = json.loads(header_line)
signature_tampered["signature"]["signature"] = base64.b64encode(b"\x00" * 64).decode("ascii")
with open(os.path.join(tamper_dir, "signature-tamper.jsonl"), "w", encoding="utf-8") as f:
    f.write(json.dumps(signature_tampered, separators=(",", ":"), ensure_ascii=False) + "\n")
    for record in records:
        f.write(json.dumps(record, separators=(",", ":"), ensure_ascii=False) + "\n")

header_tampered = dict(header)
header_tampered["unexpected"] = "forged"
with open(os.path.join(tamper_dir, "header-tamper.jsonl"), "w", encoding="utf-8") as f:
    f.write(json.dumps(header_tampered, separators=(",", ":"), ensure_ascii=False) + "\n")
    for record in records:
        f.write(json.dumps(record, separators=(",", ":"), ensure_ascii=False) + "\n")

# Copy the export directory for a sidecar tamper directory check.
tamper_dir_copy = os.path.join(tamper_dir, "dir")
os.makedirs(tamper_dir_copy, exist_ok=True)
for name in os.listdir(export_dir):
    if name == "tamper":
        continue
    source = os.path.join(export_dir, name)
    if os.path.isfile(source):
        data = open(source, "rb").read()
        with open(os.path.join(tamper_dir_copy, name), "wb") as f:
            f.write(data)
sidecar_name = batch_entry["file_name"] + ".sha256"
sidecar_path = os.path.join(tamper_dir_copy, sidecar_name)
with open(sidecar_path, "w", encoding="utf-8") as f:
    f.write("0" * 64 + "  " + batch_entry["file_name"] + "\n")
PY

# 5. Offline verifier commands inside the CA container: clean directory/file
# verification with device key directory and expected persisted chain head,
# explicit anchors for the non-genesis batch/final files, and fail-closed
# tamper cases.
read -r batch_start_seq batch_start_hash < "$TMP/batch-anchor.txt"
read -r final_start_seq final_start_hash < "$TMP/final-anchor.txt"
compose run --rm --no-deps -T \
  --volume "$TMP/export:/export" \
  --volume "$TMP/keys:/keys" \
  --volume "$TMP/tamper:/tamper" \
  -e "FINAL_FILE=$(cat "$TMP/final-file.txt")" \
  -e "BATCH_START_SEQ=$batch_start_seq" \
  -e "BATCH_START_HASH=$batch_start_hash" \
  -e "FINAL_START_SEQ=$final_start_seq" \
  -e "FINAL_START_HASH=$final_start_hash" \
  -e "HEAD_SEQ=$head_seq" \
  -e "HEAD_HASH=$head_hash" \
  -e "BATCH_ID=$batch_id" \
  ca sh -c '
    set -eu
    test -f /export/manifest.jsonl
    test -f "/export/$FINAL_FILE"
    ca-audit-verify -input "/export/audit-v1-batch-$BATCH_ID.jsonl" -device-key-dir /keys \
      -start-seq "$BATCH_START_SEQ" -start-hash "$BATCH_START_HASH"
    ca-audit-verify -input "/export/$FINAL_FILE" -device-key-dir /keys \
      -start-seq "$FINAL_START_SEQ" -start-hash "$FINAL_START_HASH" \
      -expect-head-seq "$HEAD_SEQ" -expect-head-hash "$HEAD_HASH"
    ca-audit-export -action verify -dir /export -device-key-dir /keys \
      -expect-head-seq "$HEAD_SEQ" -expect-head-hash "$HEAD_HASH"
    if ca-audit-verify -input "/export/$FINAL_FILE" -device-key-dir /keys \
      -start-seq "$FINAL_START_SEQ" -start-hash "$FINAL_START_HASH" \
      -expect-head-seq "$HEAD_SEQ" -expect-head-hash 0000000000000000000000000000000000000000000000000000000000000000 >/dev/null 2>&1; then
      echo "expected-head mismatch was accepted" >&2
      exit 1
    fi
    for tamper in payload-tamper.jsonl rejected-tamper.jsonl signature-tamper.jsonl header-tamper.jsonl; do
      if ca-audit-verify -input "/tamper/$tamper" -device-key-dir /keys \
        -start-seq "$BATCH_START_SEQ" -start-hash "$BATCH_START_HASH" >/dev/null 2>&1; then
        echo "tampered file $tamper was accepted" >&2
        exit 1
      fi
    done
    if ca-audit-export -action verify -dir /tamper/dir -device-key-dir /keys >/dev/null 2>&1; then
      echo "tampered sidecar directory was accepted" >&2
      exit 1
    fi
    echo "offline verifier and tamper checks complete"
  '

echo "audit export e2e checks complete"
