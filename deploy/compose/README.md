# Compose integration environment (S13 / T148)

The repository-root `compose.yaml` and this directory contain the
development/acceptance Docker Compose stack for the `/v1` CA service. It is intended for local verification, public CI smoke tests
and S13 end-to-end acceptance; it is **not** a production deployment template
and the mock components are not production security boundaries.

## Services and topology

| Service | Image/source | Purpose | Boundary |
|---|---|---|---|
| `ca-init` | `cmd/ca-dev-init` (compose target `dev-init`) | Generates runtime-only secrets, dev TLS server cert/key and dev device-CA cert/key into the `ca-runtime` local volume | One-shot dev setup; never committed |
| `postgres` | `postgres:16-alpine` | Real CA state store with embedded migrations applied by `ca-bootstrap` / `ca-service` | Data and WAL live in the local `postgres-data` Docker volume, never on NAS/SMB |
| `mock-openbao` | `cmd/ca-mock-openbao` | Mock of the minimal OpenBao Transit API (`GET /v1/transit/keys/{name}`, `POST /v1/transit/sign/{name}`, `X-Vault-Token`, plus `/dev/ca.pub`) | Development-only mock KMS; holds a local Ed25519 dev key in `openbao-data` |
| `mock-idp` | `cmd/ca-mock-idp` | Mock IdP/CMDB attribute endpoint `POST /v1/attributes` returning `idp_groups`, `cmdb_groups`, `values` for the CA policy adapter | Development-only mock IdP; fixed groups, never returns an authorization decision and never replaces policy |
| `ca-bootstrap` | `compose target ca` | Waits for the mock OpenBao public key, publishes it to `ca-trust`, runs `ca-migrate`, imports the public key with `ca-admin key add` (generating the initial bundle/KRL) | One-shot bootstrap; only public key material goes to `ca-trust` |
| `ca` | real `cmd/ca-service` from this repo | Real CA process over HTTPS/TLS 1.3, real device mTLS issuance path, real `openbao-transit` signer HTTP path and real policy evaluation | Dev signer boundary is the mock OpenBao service; no production KMS claim |
| `target-sshd` | Alpine OpenSSH (`target-sshd.Dockerfile`) | Linux Target sshd that trusts the CA public key via `TrustedUserCAKeys /trust/ca.pub`, user `smoke`, certificate-only login | Development target; no user passwords/keys are configured |

The CA service is reached on `127.0.0.1:${SSHCA_COMPOSE_CA_PORT:-8443}` with the
dev server CA certificate generated at runtime at
`/run/sshca/server-ca.pem` inside the `ca` container (copy it out with
`docker compose ... cp ca:/run/sshca/server-ca.pem ./server-ca.pem`, or use the
smoke script). Postgres is published on
`127.0.0.1:${SSHCA_COMPOSE_PG_PORT:-55433}`, mock OpenBao on
`127.0.0.1:${SSHCA_COMPOSE_OPENBAO_PORT:-18200}`, mock IdP on
`127.0.0.1:${SSHCA_COMPOSE_IDP_PORT:-18080}` and Target sshd on
`127.0.0.1:${SSHCA_COMPOSE_SSH_PORT:-2222}`. All published ports bind to
loopback only.

## Prerequisites

- Docker Engine with Compose v2 (`docker compose`).
- A sibling checkout of the public contract repository at the pinned tag:

  ```text
  ../sshCA-center/            # wuyuzaddd/ssh-ca-center at the CI-pinned tag
  ```

  The compose build passes it as the BuildKit additional context `contract`
  (the CA module's `replace sshca.local/contract => ../sshCA-center/models/go`
  path). If the checkout is elsewhere, set `SSHCA_CONTRACT_DIR` to its absolute
  path before running Compose. No private repository checkout is required and
  the compose stack does not check out any repositories at runtime.
- For `scripts/compose-smoke.sh`: `curl`, `openssl`, `python3`, `ssh-keyscan`
  and `ssh-keygen` on the host. If outbound Go module downloads need an HTTP
  proxy, export `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` before building; Compose
  forwards those build arguments to the image build.

## Start from zero

From the CA repository root:

```bash
docker compose -f compose.yaml up -d --build
```

This starts `ca-init` (one-shot), Postgres, mock OpenBao, mock IdP, then
`ca-bootstrap` (one-shot) and finally the CA, and publishes the Target sshd
trust key. The CA `/healthz` and `/readyz` endpoints are HTTPS-only in this
stack:

```bash
# Copy the runtime dev TLS CA certificate out of the container.
docker compose -p <project> -f compose.yaml \
  cp ca:/run/sshca/server-ca.pem ./server-ca.pem

curl --cacert ./server-ca.pem https://127.0.0.1:8443/healthz   # ok
curl --cacert ./server-ca.pem https://127.0.0.1:8443/readyz    # ready
```

`/healthz` is liveness only. `/readyz` is fail-closed: it returns `503`
`SERVICE_UNAVAILABLE` if Postgres or the current signer/KMS signing probe is
unavailable. Both are internal operational endpoints outside the client
OpenAPI contract.

### Issue a one-time enrollment token and enroll a device

The frozen contract has no HTTP enrollment-token endpoint. Use the T147
`ca-admin` bootstrap CLI inside the running stack:

```bash
docker compose -p <project> -f compose.yaml \
  run --rm --no-deps -T ca \
  ca-admin enrollment-token issue \
    --device-uuid 22222222-2222-4222-8222-222222222222 \
    --client-type LINUX_HEADLESS \
    --subject-uuid 11111111-1111-4111-8111-111111111111 \
    --subject-account smoke@corp.example.com \
    --subject-type HUMAN \
    --ttl 1h --actor compose-operator
```

Capture stdout, use the `token:` line once in
`Authorization: Bearer <token>`, and do not persist or log it. Then send
`POST /v1/devices/enroll` over HTTPS with a PKCS#10 CSR and an
`Idempotency-Key`; enrollment returns the device mTLS certificate/chain, a
short-lived device token and `approval_capable=false` for `LINUX_HEADLESS`.
Subsequent authenticated API calls (including `GET /v1/ca/public-keys` and
`GET /v1/revocations/krl`) use the issued mTLS client certificate plus the
device bearer token. See `CA-SERVICE.md` for the full S2/S6 semantics.

### Automated zero-to-deploy smoke and repeatability

```bash
scripts/compose-smoke.sh
```

The smoke script creates an isolated compose project with fresh local volumes
and random loopback ports, builds the images, waits for
`/healthz`/`/readyz`, verifies the mock IdP attribute endpoint, issues one
one-time enrollment token via `ca-admin`, generates a device CSR and enrolls
it over HTTPS, performs an mTLS-authenticated CA trust-bundle read (plus
ETag/304) and KRL read, and verifies the Target sshd is reachable with the same
CA public key in `/trust/ca.pub`. On failure it dumps compose status/logs and
removes containers, networks and volumes. On success it also removes them.
Run it twice (as CI does) to verify clean repeatability. Set
`SSHCA_COMPOSE_KEEP=1` to keep a failed project for inspection.

## Configuration

- `ca.env`: committed non-secret CA configuration sample (listen address, TLS
  and device-CA file paths, signer backend/key id, mock OpenBao/IdP URLs,
  policy path, TTL/poll settings). Do not add passwords, tokens, private keys or
  HMAC secrets.
- `policy.yaml`: committed development policy sample. Target group
  `compose-dev-targets` matches the mock IdP/CMDB attributes `dev` and
  `team-a`, so it exercises `SSHCA_POLICY_ATTRIBUTE_URL`.
- Runtime-only generated files in the local `ca-runtime` Docker volume (never
  committed, never in the repository): `postgres-password`,
  `token-hmac-secret`, `openbao-token`, `idp-token`, `server-ca.pem`,
  `tls.crt`/`tls.key`, `device-ca.crt`/`device-ca.key`, and the public `ca.pub`.
  `ca-entrypoint.sh` exports these as environment variables only into the
  container process; `ca-dev-init` is idempotent while the volume exists.
- `mock-openbao` persists its development Ed25519 seed in the local
  `openbao-data` volume (`/data/ed25519.key`), not in the repository.
- Override local ports with `SSHCA_COMPOSE_CA_PORT`,
  `SSHCA_COMPOSE_PG_PORT`, `SSHCA_COMPOSE_OPENBAO_PORT`,
  `SSHCA_COMPOSE_IDP_PORT`, `SSHCA_COMPOSE_SSH_PORT`; override the compose
  project name with `-p` or `SSHCA_COMPOSE_PROJECT`.
- Resource limits are set for the local 12-core/8 GiB workstation budget
  (Postgres 512 MiB, CA 256 MiB, bootstrap 128 MiB, Target sshd 128 MiB,
  mocks/init 64 MiB each).

## Cleanup

```bash
docker compose -p <project> -f compose.yaml \
  down -v --remove-orphans
```

`-v` removes the `postgres-data`, `openbao-data`, `ca-runtime` and `ca-trust`
local volumes, so generated dev secrets/keys and database state are discarded.
A subsequent `up -d --build` starts from zero and generates fresh material.
Never point `postgres-data` or Postgres `PGDATA` at a NAS/SMB mount; local data
and WAL are intentionally kept on local disk.

## Mock and development boundaries

- **Mock OpenBao** implements only the CA signer's Transit subset. It requires
  `X-Vault-Token` and fails closed with `403` on a wrong token, validates
  `hash_algorithm=none`/`prehashed=false` for Ed25519 and stores its dev key in
  a local volume. It is not OpenBao, has no production key protection, no
  clustering/audit/seal and exposes the public key at `/dev/ca.pub` for local
  bootstrap. Production deployments must use the real `openbao-transit`
  backend (or another supported production KMS) with production credentials.
- **Mock IdP** returns fixed `idp_groups`/`cmdb_groups`/`values` after bearer
  token auth. It never returns `ALLOW`/`DENY`; the CA's YAML policy remains
  authoritative. Production must use a real IdP/CMDB adapter and issue tokens
  outside the repository. Mock IdP unavailability makes policy evaluation fail
  closed (`DENY`/error) in the CA, not open.
- **`ca-dev-init`** generates self-signed dev TLS/device CA material and
  secrets at runtime with no committed values. These certificates are not
  production trust roots; rotate/replace them for any real deployment.
- **Target sshd** is an ephemeral Alpine container with certificate-only auth
  for user `smoke` and `TrustedUserCAKeys /trust/ca.pub`. It is a verification
  target, not a hardened bastion; full client/E2E and manual real-host
  acceptance remain separate tickets.
- **CA service** is the real process and real TLS/mTLS/policy/signer-HTTP path,
  with `SSHCA_SIGNER_BACKEND=openbao-transit` pointed at the mock for local
  development. Its security properties depend on replacing the mock boundary
  before production.

## Troubleshooting

- **Build cannot find `sshca.local/contract` / `../sshCA-center`**: check out
  `wuyuzaddd/ssh-ca-center` at the pinned tag as a sibling of this repo
  (`../sshCA-center`), or export `SSHCA_CONTRACT_DIR=/absolute/path` pointing
  at it. In CI the public contract checkout is linked to
  `$GITHUB_WORKSPACE/../sshCA-center`; no private repo is used.
- **Go module download timeout during image build**: the build stage downloads
  Go modules. Export `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` for your environment
  before `compose up --build` (Compose forwards them as build args), or use a
  pre-populated module proxy.
- **`ca` is healthy but `/readyz` returns `503`**: inspect
  `docker compose ... logs ca mock-openbao postgres`. `/readyz` fails closed
  when Postgres is unreachable or when the live signer signing probe fails
  (for example mock OpenBao stopped or token mismatch from a partially deleted
  volume). A clean `down -v` removes all generated volumes and resets both.
- **`ca-bootstrap` exits non-zero**: logs include `ca-bootstrap: ...`. Common
  causes are a stale partial volume with a CA key id that already exists with
  different key material, or mock OpenBao not reachable. Remove volumes with
  `down -v` and restart from zero; do not edit `ca_keys` manually.
- **Port already in use**: set the `SSHCA_COMPOSE_*_PORT` variables or use
  `scripts/compose-smoke.sh`, which selects free loopback ports automatically.
- **TLS certificate verification errors**: use the generated
  `/run/sshca/server-ca.pem` from the `ca` container as `--cacert`; the dev
  server certificate includes SANs for `ca`, `ca-service`, `localhost` and
  `127.0.0.1`. Do not disable verification when testing mTLS behavior.
- **Target sshd unreachable or rejects the CA**: verify
  `docker compose ... exec target-sshd sh -c 'grep TrustedUserCAKeys /etc/ssh/sshd_config; wc -c /trust/ca.pub'`
  and ensure `ca-bootstrap` completed. `/trust/ca.pub` must match the public key
  in `/v1/ca/public-keys`; a mismatched key usually means the `openbao-data` and
  `ca-runtime`/`ca-trust` volumes came from different runs—reset with
  `down -v`.
- **Enrollment token rejected**: enrollment tokens are single-use,
  device/client-type/Subject-bound and expire after `--ttl`. Re-issue with
  `ca-admin enrollment-token issue`; do not reuse a token captured from logs
  (do not log it in the first place).

## Minimal upgrade and rollback path

This directory is a development/acceptance stack. For a code upgrade, check
out the new CA commit, run `docker compose ... up -d --build` and re-run
`scripts/compose-smoke.sh` against fresh volumes. Postgres migrations are
forward-only; for this integration stack, rolling back to an older commit is
supported by checking out the older commit, rebuilding, and using a fresh
volume (`down -v`) unless a explicitly validated forward-compatible schema is
required. Full production upgrade/backup/rollback procedures and data
compatibility are documented by S13/T155 release documentation; this stack
does not claim production upgrade safety.
