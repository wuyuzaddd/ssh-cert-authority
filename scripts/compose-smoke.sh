#!/usr/bin/env bash
# Zero-to-deploy smoke test for the S13 docker compose integration stack.
#
# It starts an isolated compose project with fresh local volumes, waits for the
# CA readiness probes, provisions a one-time enrollment token with the T147
# ca-admin CLI, enrolls a Linux headless device over HTTPS/mTLS, reads the CA
# trust bundle/KRL, checks the mock IdP attribute endpoint and verifies that the
# Linux Target sshd is reachable with the CA public key trusted.
#
# Generated secrets, private keys and tokens stay in temporary files (0700 dir,
# 0600 files) and named compose volumes; they are never written to the
# repository or printed. Containers and volumes are removed on success, failure
# and interrupt unless SSHCA_COMPOSE_KEEP=1 is set for post-debugging (which
# keeps the compose project on success too; the host temp dir is still removed).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE_FILE="$ROOT/compose.yaml"
PROJECT="${SSHCA_COMPOSE_PROJECT:-sshca-s13-smoke-$$}"

if [ ! -f "$COMPOSE_FILE" ]; then
  echo "compose smoke: missing $COMPOSE_FILE" >&2
  exit 1
fi

if [ -z "${SSHCA_CONTRACT_DIR:-}" ]; then
  SSHCA_CONTRACT_DIR="$(cd "$ROOT/.." && pwd)/sshCA-center"
fi
if [ ! -f "$SSHCA_CONTRACT_DIR/models/go/go.mod" ]; then
  echo "compose smoke: contract checkout not found at $SSHCA_CONTRACT_DIR (set SSHCA_CONTRACT_DIR)" >&2
  exit 1
fi
SSHCA_CONTRACT_DIR="$(cd "$SSHCA_CONTRACT_DIR" && pwd)"
export SSHCA_CONTRACT_DIR

for bin in docker curl openssl python3 ssh-keyscan ssh-keygen; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    echo "compose smoke: required host tool '$bin' is not installed" >&2
    exit 1
  fi
done

# Validate the contract checkout tag before building the images so a stale or
# wrong contract checkout fails fast instead of producing a mismatched image.
if ! python3 "$ROOT/scripts/check_contract_pin.py" --contract-dir "$SSHCA_CONTRACT_DIR"; then
  echo "compose smoke: contract checkout at $SSHCA_CONTRACT_DIR does not match the CI-pinned tag" >&2
  exit 1
fi

# Pick five distinct loopback ports while holding the sockets open, then close
# them before Compose binds. CI sets fixed isolated ports via workflow env and
# local runs can override any port with SSHCA_COMPOSE_*_PORT to avoid the small
# bind/close window entirely.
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
  echo "compose smoke: failed to allocate five distinct loopback ports" >&2
  exit 1
fi
: "${SSHCA_COMPOSE_CA_PORT:=${ports[0]}}"
: "${SSHCA_COMPOSE_PG_PORT:=${ports[1]}}"
: "${SSHCA_COMPOSE_OPENBAO_PORT:=${ports[2]}}"
: "${SSHCA_COMPOSE_IDP_PORT:=${ports[3]}}"
: "${SSHCA_COMPOSE_SSH_PORT:=${ports[4]}}"
export SSHCA_COMPOSE_CA_PORT SSHCA_COMPOSE_PG_PORT SSHCA_COMPOSE_OPENBAO_PORT \
  SSHCA_COMPOSE_IDP_PORT SSHCA_COMPOSE_SSH_PORT

TMP="$(mktemp -d "${TMPDIR:-/tmp}/sshca-compose-smoke.XXXXXX")"
chmod 700 "$TMP"

compose() {
  docker compose -p "$PROJECT" -f "$COMPOSE_FILE" "$@"
}

cleanup_stack() {
  if [ "${SSHCA_COMPOSE_KEEP:-0}" = "1" ]; then
    echo "compose smoke: SSHCA_COMPOSE_KEEP=1, keeping project $PROJECT" >&2
    return 0
  fi
  compose down -v --remove-orphans >/dev/null 2>&1 || true
}

dump_diagnostics() {
  echo "compose smoke: FAILED, collecting diagnostics for project $PROJECT" >&2
  compose ps -a >&2 || true
  compose logs --no-color --tail=200 ca-init ca-bootstrap postgres mock-openbao mock-idp ca target-sshd >&2 || true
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
    echo "compose smoke passed (project $PROJECT)"
  fi
  exit "$status"
}
trap on_exit EXIT
trap 'exit 130' INT TERM

fail() {
  echo "compose smoke: $*" >&2
  exit 1
}

# Build and start the stack. Compose waits for the one-shot init/bootstrap
# dependencies and healthy Postgres/mock services before starting the CA.
compose up -d --build

# Fetch the dev TLS server CA certificate created by ca-dev-init from the
# running CA container into a private temporary file.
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

# Mock IdP must serve the IdP/CMDB attribute interface used by the policy
# adapter. Run inside the container so the generated token stays there.
idp_json="$(compose exec -T mock-idp sh -c 'curl -fsS -H "Authorization: Bearer $(cat /run/sshca-idp/idp-token)" -H "Content-Type: application/json" --data-binary "{\"subject_uuid\":\"11111111-1111-4111-8111-111111111111\",\"target_uuid\":\"33333333-3333-4333-8333-333333333333\"}" http://127.0.0.1:8080/v1/attributes')" ||
  fail "mock IdP attribute endpoint request failed"
printf '%s' "$idp_json" | python3 -c '
import json, sys
data = json.load(sys.stdin)
assert "team-a" in data.get("idp_groups", []), data
assert "dev" in data.get("cmdb_groups", []), data
' || fail "mock IdP returned unexpected attributes"

# Use the T147 bootstrap CLI to issue a one-time enrollment token. The
# plaintext token is written only to a 0600 file under the 0700 temp directory
# (never printed/echoed) and removed once the enrollment request is prepared.
device_uuid="22222222-2222-4222-8222-222222222222"
subject_uuid="11111111-1111-4111-8111-111111111111"
subject_account="smoke@corp.example.com"
token_err="$TMP/token-issue.err"
if ! token_output="$(compose run --rm --no-deps -T ca ca-admin enrollment-token issue \
  --device-uuid "$device_uuid" \
  --client-type LINUX_HEADLESS \
  --subject-uuid "$subject_uuid" \
  --subject-account "$subject_account" \
  --subject-type HUMAN \
  --ttl 1h \
  --actor compose-smoke 2>"$token_err")"; then
  sed -n '1,120p' "$token_err" >&2 || true
  fail "ca-admin enrollment-token issue failed"
fi
enroll_token="$(printf '%s\n' "$token_output" | sed -n 's/^token: //p')"
unset token_output
[ -n "$enroll_token" ] || fail "ca-admin did not print a one-time enrollment token"
printf '%s\n' "$enroll_token" > "$TMP/enroll-token"
chmod 600 "$TMP/enroll-token"
unset enroll_token

# Generate a device key + PKCS#10 CSR in the private temp directory.
openssl ecparam -name prime256v1 -genkey -noout -out "$TMP/device-key.pem" 2>/dev/null ||
  fail "unable to generate device key"
chmod 600 "$TMP/device-key.pem"
openssl req -new -key "$TMP/device-key.pem" -out "$TMP/device.csr.pem" \
  -subj "/CN=compose-smoke-device" 2>/dev/null || fail "unable to generate device CSR"

python3 - "$TMP/device.csr.pem" "$TMP/enroll.json" "$device_uuid" "$subject_uuid" "$subject_account" <<'PY'
import json
import sys

csr = open(sys.argv[1], encoding="utf-8").read()
body = {
    "device_uuid": sys.argv[3],
    "hostname": "compose-smoke-device",
    "platform": "LINUX",
    "client_type": "LINUX_HEADLESS",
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
  -H "Idempotency-Key: compose-smoke-enroll-1" \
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
assert response.get("client_type") == "LINUX_HEADLESS", response
assert response.get("approval_capable") is False, response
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

# Authenticated mTLS read of the CA trust bundle verifies the real TLS/mTLS
# boundary and the bootstrap-imported signer public key.
bundle_status="$(curl -sS --max-time 15 \
  --cacert "$TMP/server-ca.pem" \
  --cert "$TMP/device-cert.pem" \
  --key "$TMP/device-key.pem" \
  -D "$TMP/bundle.headers" \
  -o "$TMP/bundle.json" \
  -w '%{http_code}' \
  -H @"$TMP/device-auth" \
  "https://127.0.0.1:${SSHCA_COMPOSE_CA_PORT}/v1/ca/public-keys")" ||
  fail "CA public-key bundle request failed"
[ "$bundle_status" = "200" ] || fail "CA public-key bundle returned HTTP $bundle_status, want 200"

bundle_etag="$(tr -d '\r' < "$TMP/bundle.headers" | sed -n 's/^[Ee][Tt][Aa][Gg]: //p' | head -n 1)"
[ -n "$bundle_etag" ] || fail "CA public-key bundle response has no ETag"

python3 - "$TMP/bundle.json" <<'PY'
import json
import sys

bundle = json.load(open(sys.argv[1], encoding="utf-8"))
assert bundle.get("bundle_version", 0) >= 1, bundle
keys = [k for k in bundle.get("keys", []) if k.get("key_id") == "compose-dev-ca"]
assert len(keys) == 1, "compose-dev-ca key missing from bundle"
key = keys[0]
assert key.get("status") == "ACTIVE", key
assert key.get("algorithm") == "ssh-ed25519", key
assert (key.get("public_key") or "").startswith("ssh-ed25519 "), key
assert key.get("fingerprint_sha256"), key
revocation = bundle.get("revocation") or {}
assert revocation.get("krl_available") is True, revocation
PY

not_modified="$(curl -sS --max-time 15 \
  --cacert "$TMP/server-ca.pem" \
  --cert "$TMP/device-cert.pem" \
  --key "$TMP/device-key.pem" \
  -o /dev/null \
  -w '%{http_code}' \
  -H @"$TMP/device-auth" \
  -H "If-None-Match: $bundle_etag" \
  "https://127.0.0.1:${SSHCA_COMPOSE_CA_PORT}/v1/ca/public-keys")" ||
  fail "conditional CA public-key bundle request failed"
[ "$not_modified" = "304" ] || fail "conditional CA public-key bundle returned HTTP $not_modified, want 304"

krl_status="$(curl -sS --max-time 15 \
  --cacert "$TMP/server-ca.pem" \
  --cert "$TMP/device-cert.pem" \
  --key "$TMP/device-key.pem" \
  -o "$TMP/krl.bin" \
  -w '%{http_code}' \
  -H @"$TMP/device-auth" \
  "https://127.0.0.1:${SSHCA_COMPOSE_CA_PORT}/v1/revocations/krl")" ||
  fail "CA KRL request failed"
[ "$krl_status" = "200" ] || fail "CA KRL returned HTTP $krl_status, want 200"
[ "$(head -c 6 "$TMP/krl.bin")" = "SSHKRL" ] || fail "CA KRL does not start with the OpenSSH magic"

# Target sshd must be reachable and trust the same CA public key as the bundle.
deadline=$((SECONDS + 60))
target_ready=0
while [ "$SECONDS" -lt "$deadline" ]; do
  if keyscan="$(ssh-keyscan -t ed25519 -p "$SSHCA_COMPOSE_SSH_PORT" -T 3 127.0.0.1 2>/dev/null)" &&
    [ -n "$keyscan" ] && printf '%s\n' "$keyscan" | grep -q 'ssh-ed25519 '; then
    target_ready=1
    break
  fi
  sleep 1
done
[ "$target_ready" = "1" ] || fail "Target sshd did not become reachable on 127.0.0.1:${SSHCA_COMPOSE_SSH_PORT}"

compose exec -T target-sshd sh -c \
  'grep -Eq "^[[:space:]]*TrustedUserCAKeys[[:space:]]+/trust/ca.pub$" /etc/ssh/sshd_config && test -s /trust/ca.pub' ||
  fail "Target sshd is missing TrustedUserCAKeys /trust/ca.pub"

expected_ca_key="$(python3 - "$TMP/bundle.json" <<'PY'
import json
import sys

bundle = json.load(open(sys.argv[1], encoding="utf-8"))
key = next(k for k in bundle["keys"] if k["key_id"] == "compose-dev-ca")
print(" ".join(key["public_key"].split()[:2]))
PY
)"
actual_ca_key="$(compose exec -T target-sshd sh -c 'cut -d" " -f1,2 /trust/ca.pub' | tr -d '\r')"
[ "$expected_ca_key" = "$actual_ca_key" ] ||
  fail "Target sshd trusted CA key does not match the CA public-key bundle"

echo "compose smoke checks complete"
