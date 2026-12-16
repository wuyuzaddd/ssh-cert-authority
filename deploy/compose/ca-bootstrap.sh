#!/bin/sh
# One-shot compose bootstrap:
# 1. fetch the mock OpenBao development CA public key (public material only)
#    into a private temporary directory,
# 2. publish it to the Target sshd trust volume,
# 3. apply embedded Postgres migrations,
# 4. import the public key into the CA trust bundle via ca-admin. Exit code 3
#    from `ca-admin key add` means the key_id is already registered, so a
#    restart on an existing local volume is idempotent without scraping
#    human-readable stderr text.
set -eu

TRUST_DIR="${SSHCA_COMPOSE_TRUST_DIR:-/trust}"
mkdir -p "$TRUST_DIR"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sshca-bootstrap.XXXXXX")"
chmod 700 "$WORK_DIR"
cleanup() {
  rm -rf "$WORK_DIR"
  rm -f "$TRUST_DIR/ca.pub.tmp"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

PUB_SRC="$WORK_DIR/ca.pub"
attempt=0
until curl -fsS --max-time 5 -o "$PUB_SRC" "http://mock-openbao:8200/dev/ca.pub"; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 60 ]; then
    echo "ca-bootstrap: mock OpenBao did not publish its CA public key" >&2
    exit 1
  fi
  sleep 1
done
chmod 644 "$PUB_SRC"
cp "$PUB_SRC" "$TRUST_DIR/ca.pub.tmp"
chmod 644 "$TRUST_DIR/ca.pub.tmp"
mv "$TRUST_DIR/ca.pub.tmp" "$TRUST_DIR/ca.pub"

ca-migrate

key_id="${SSHCA_SIGNER_KEY_ID:-compose-dev-ca}"
status=0
err="$(ca-admin key add --key-id "$key_id" --public-key-file "$PUB_SRC" \
  --actor compose-bootstrap --reason "compose dev CA key" 2>&1 >/dev/null)" || status=$?
case "$status" in
  0)
    ;;
  3)
    echo "ca-bootstrap: CA key $key_id already registered"
    ;;
  *)
    if [ -n "$err" ]; then
      printf '%s\n' "$err" >&2
    fi
    echo "ca-bootstrap: CA key import failed (exit $status)" >&2
    exit 1
    ;;
esac

echo "ca-bootstrap: migrations applied, CA public key imported, Target trust material published"
