#!/bin/sh
# One-shot compose bootstrap:
# 1. fetch the mock OpenBao development CA public key (public material only),
# 2. publish it to the Target sshd trust volume,
# 3. apply embedded Postgres migrations,
# 4. import the public key into the CA trust bundle via ca-admin.
set -eu

RUNTIME_DIR="${SSHCA_COMPOSE_RUNTIME_DIR:-/run/sshca}"
TRUST_DIR="${SSHCA_COMPOSE_TRUST_DIR:-/trust}"
mkdir -p "$TRUST_DIR"

attempt=0
until curl -fsS --max-time 5 -o "$RUNTIME_DIR/ca.pub.tmp" "http://mock-openbao:8200/dev/ca.pub"; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 60 ]; then
    echo "ca-bootstrap: mock OpenBao did not publish its CA public key" >&2
    exit 1
  fi
  sleep 1
done
chmod 644 "$RUNTIME_DIR/ca.pub.tmp"
mv "$RUNTIME_DIR/ca.pub.tmp" "$RUNTIME_DIR/ca.pub"
cp "$RUNTIME_DIR/ca.pub" "$TRUST_DIR/ca.pub.tmp"
chmod 644 "$TRUST_DIR/ca.pub.tmp"
mv "$TRUST_DIR/ca.pub.tmp" "$TRUST_DIR/ca.pub"

ca-migrate

key_id="${SSHCA_SIGNER_KEY_ID:-compose-dev-ca}"
if ca-admin --dry-run key add --key-id "$key_id" --public-key-file "$RUNTIME_DIR/ca.pub" \
  --actor compose-bootstrap >/dev/null 2>"$RUNTIME_DIR/bootstrap.err"; then
  ca-admin key add --key-id "$key_id" --public-key-file "$RUNTIME_DIR/ca.pub" \
    --actor compose-bootstrap --reason "compose dev CA key"
elif grep -q "CA key already exists" "$RUNTIME_DIR/bootstrap.err"; then
  echo "ca-bootstrap: CA key $key_id already registered"
else
  cat "$RUNTIME_DIR/bootstrap.err" >&2
  exit 1
fi
rm -f "$RUNTIME_DIR/bootstrap.err"

echo "ca-bootstrap: migrations applied, CA public key imported, Target trust material published"
