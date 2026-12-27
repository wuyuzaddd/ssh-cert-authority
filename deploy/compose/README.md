# Compose integration environment (S13 / T148)

The repository-root `compose.yaml` and this directory contain the
development/acceptance Docker Compose stack for the `/v1` CA service. It is intended for local verification, public CI smoke tests
and S13 end-to-end acceptance; it is **not** a production deployment template
and the mock components are not production security boundaries. Runtime
secrets use separate least-privilege local volumes so each service sees only
its own credentials (details below).

## Services and topology

| Service | Image/source | Purpose | Boundary |
|---|---|---|---|
| `ca-init` | `cmd/ca-dev-init` (compose target `dev-init`) | Generates runtime-only secrets, dev TLS server cert/key and dev device-CA cert/key into separate least-privilege local volumes | One-shot dev setup; never committed |
| `postgres` | `postgres:16-alpine` | Real CA state store with embedded migrations applied by `ca-bootstrap` / `ca-service` | Data and WAL live in the local `postgres-data` Docker volume, never on NAS/SMB; mounts only `postgres-secret` |
| `mock-openbao` | `cmd/ca-mock-openbao` | Mock of the minimal OpenBao Transit API (`GET /v1/transit/keys/{name}`, `POST /v1/transit/sign/{name}`, `X-Vault-Token`, plus development-only `/dev/ca.pub` and `/dev/keys/{name}`; state-mutating `POST /dev/keys/{name}` also requires the existing dev token) | Development-only mock KMS; holds a local Ed25519 dev key in `openbao-data` and mounts only `openbao-token` |
| `mock-idp` | `cmd/ca-mock-idp` | Mock IdP/CMDB attribute endpoint `POST /v1/attributes` returning `idp_groups`, `cmdb_groups`, `values` for the CA policy adapter | Development-only mock IdP; fixed groups, never returns an authorization decision and never replaces policy; mounts only `idp-token` |
| `ca-bootstrap` | `compose target ca` | Waits for the mock OpenBao public key, publishes it to `ca-trust`, runs `ca-migrate`, imports the public key with `ca-admin key add` (exit code `3` means the key id is already registered, making restarts on the same volumes idempotent; conflicting key material fails the smoke) | One-shot bootstrap; mounts only `postgres-secret` and public `ca-trust`; no CA private material |
| `ca` | real `cmd/ca-service` from this repo | Real CA process over HTTPS/TLS 1.3, real device mTLS issuance path, real `openbao-transit` signer HTTP path and real policy evaluation | Dev signer boundary is the mock OpenBao service; no production KMS claim |
| `target-sshd` | Alpine OpenSSH (`target-sshd.Dockerfile`) | Linux Target sshd that trusts the CA public key via `TrustedUserCAKeys /trust/ca.pub`, checks `RevokedKeys /etc/ssh/revoked_keys` (initialized to a valid empty KRL; the T151 E2E syncs the CA KRL into it), user `smoke` unlocked for certificate-only login, no authorized_keys | Development target; no user passwords/keys are configured |
| `hop-sshd` (profile `e2e`) | Same Alpine OpenSSH image with `image: sshca-compose-hop-sshd:local` | TCP-only ProxyJump TransportHop sshd trusting the CA public key; used only by the core E2E `e2e` profile; holds no Target certificate | Development hop; started only with `--profile e2e` |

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
  path before running Compose. `scripts/compose-smoke.sh` runs
  `python3 scripts/check_contract_pin.py --contract-dir "$SSHCA_CONTRACT_DIR"`
  before building and fails fast if the checkout is not at the CI-pinned
  contract tag. No private repository checkout is required and the compose
  stack does not check out any repositories at runtime.
- For `scripts/compose-smoke.sh`: `curl`, `openssl`, `python3`, `ssh-keyscan`
  and `ssh-keygen` on the host. If outbound Go module downloads need an HTTP
  proxy, export `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` before building; Compose
  forwards those build arguments to the image build.

## Start from zero

From the CA repository root:

```bash
export PROJECT=sshca-demo      # explicit project name for every later command
docker compose -p "$PROJECT" -f compose.yaml up -d --build
```

All later manual `docker compose` commands in this document pass the same
`-p "$PROJECT"` (define it again with `export PROJECT=sshca-demo` in a fresh
shell), so they operate on the same containers and volumes.

This starts `ca-init` (one-shot), Postgres, mock OpenBao, mock IdP, then
`ca-bootstrap` (one-shot) and finally the CA, and publishes the Target sshd
trust key. The CA `/healthz` and `/readyz` endpoints are HTTPS-only in this
stack:

```bash
# Copy the runtime dev TLS CA certificate out of the container.
docker compose -p "$PROJECT" -f compose.yaml \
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
docker compose -p "$PROJECT" -f compose.yaml \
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
and distinct loopback ports, validates the contract checkout pin, builds the
images, waits for `/healthz`/`/readyz`, verifies the mock IdP attribute
endpoint, issues one one-time enrollment token via `ca-admin`, generates a
device CSR and enrolls it over HTTPS, performs an mTLS-authenticated CA
trust-bundle read (plus ETag/304) and KRL read, and verifies the Target sshd
is reachable with the same CA public key in `/trust/ca.pub`. It also runs the
T152 security checks against the real stack: missing mTLS, missing bearer,
tampered token and enrollment-token replay must return 401; `/metrics` must be
absent (404); stopping `mock-openbao` must make `/readyz` return a sanitized
503 while `/healthz` stays live, and restarting it must restore readiness; and
compose logs are scanned for private keys, Authorization/Bearer headers and
the plaintext enrollment/device tokens (never printing them). Temporary token
files are removed after the scan and the private temp directory (also holding
the client-generated 0600 device key) is removed on exit. On failure it dumps
compose status/logs and removes containers, networks and volumes. On success it
also removes them. Run it twice (as CI does) to verify clean repeatability. Set `SSHCA_COMPOSE_KEEP=1` to keep the compose project and its
volumes after the run (on success or failure) for inspection; the temporary
host directory is still removed. Ports are selected as five distinct free
loopback ports when not supplied; CI uses fixed isolated ports and local runs
can set `SSHCA_COMPOSE_*_PORT` explicitly to avoid the bind/close window.

### Core access-flow E2E and coverage boundaries

```bash
scripts/compose-e2e.sh
```

The core E2E script uses the `e2e` compose profile (adding `hop-sshd` as a
TCP-only ProxyJump TransportHop and a six-port allocation) and runs DIRECT
enrollment->request->approval->issuance->certificate install/use->real Target
sshd login, Via Transport Hop with real ProxyJump and audit `TransportHop_*`
fields, App Context degradation (`UNAVAILABLE`/`unknown` plus
`APP_CONTEXT_UNAVAILABLE`/`UNKNOWN_APP_CONTEXT` risk flags), two-person
approval (distinct Subjects, non-initiator, duplicate/same-person/unrouted
rejections), Single-Device Mode (`SINGLE_DEVICE_EXCEPTION` audited with no fake
second approver), negative token/mTLS boundaries and an audit export/leak scan.
To exercise Single-Device Mode the script recreates only the `ca` container
with `SSHCA_COMPOSE_POLICY_FILE=/etc/sshca/policy-single-device.yaml` on the
same Postgres state; `compose.yaml` exposes this non-secret policy selector
(default `/etc/sshca/policy.yaml`). The main `policy.yaml` keeps
`single_device_mode=false` and routes the two-person target group to a primary
approver with two secondary routed devices. The script cleans up its isolated
project, volumes and temporary keys on success/failure/interrupt and is run
twice by CI with fixed ports (`SSHCA_COMPOSE_HOP_SSH_PORT` included). See
[`E2E-COVERAGE.md`](E2E-COVERAGE.md) for the per-scenario assertions and the
platform coverage matrix (Linux client CI, Windows x64/arm64 bwssh CI,
deferred macOS, and separate manual target-host/BreakGlass gates).

### Trust lifecycle E2E (revocation, KRL and CA key rotation/rollback)

```bash
scripts/trust-lifecycle-e2e.sh
```

The T151 script starts a fresh isolated compose project with
`SSHCA_COMPOSE_POLICY_FILE=/etc/sshca/policy-trust-lifecycle.yaml` (same
topology; enables `break_glass_allowed` for a real cache certificate) and runs
an explicit trust-lifecycle drill:

- **Device revocation:** issue a standard certificate and a BreakGlass cache
  certificate for a GUI device, leave pending requests, and race four
  pre-approved requests plus real `POST /v1/certificates` standard-renewal and
  `BREAK_GLASS_CACHE` renewal workers against `POST /v1/devices/{uuid}/revoke`;
  then assert the revoked device's mTLS/token are rejected, pending issuance
  fails closed (`FAILED`, no certificate), the BreakGlass cache is cleared
  (entitlement revoke reports zero newly revoked cache certs), every committed
  serial is queued/revoked exactly once in audit, `DEVICE_REVOKED` appears in
  the device event stream, and same-key replay/new-key repeat are no-ops. A
  cleanup/retention/purge race restarts the CA with short worker intervals and
  races a second revoked device against background expiry/tombstoning of an
  aged pending request (polled as `410 REQUEST_EXPIRED`); the real-Postgres
  renewal/BreakGlass/expiry-retention-purge transaction race is covered by the
  T151 integration tests.
- **KRL:** check `ETag`/`X-KRL-Version`/`X-KRL-Generated-At`, conditional `304`,
  wrong-ETag `200`, changed KRL after revocation, `ssh-keygen -Q` parsing and
  real Target sshd connection rejection of the revoked certificate after the
  KRL is installed at `/etc/ssh/revoked_keys` and sshd reloads (the certificate
  still works before sync; sshd must log the exact substantive phrase
  `Authentication key ... revoked by file /etc/ssh/revoked_keys` and a valid
  observer certificate still works after sync).
- **CA public-key rotation/rollback:** through the external `ca-admin` CLI and
  HTTP bundle/KRL endpoints, execute aborted-candidate rollback, phase 1
  parallel trust with a real second mock OpenBao development key, short-grace
  rejection, phase 2 deprecation with an unelapsed `max_ttl + skew` grace,
  production premature-contraction refusal (`ErrCAKeyGraceActive`;
  `--emergency --dry-run` plan accepted, actual emergency covered by unit/CLI
  tests), then a local Postgres fixture ages only `grace_period_ends_at` for
  deterministic phase 3/4 contraction; last-ACTIVE/state-transition/rollback
  refusals, ETag/`bundle_version` monotonicity, KRL stability and Target
  trust-set overlap/contraction are asserted. The CA is then recreated with the
  new ACTIVE signer via `SSHCA_COMPOSE_SIGNER_KEY_ID`/`SSHCA_COMPOSE_OPENBAO_KEY_NAME`
  (both are compose overrides on the `ca` service); the old DEPRECATED and then
  REVOKED signer configurations fail `/readyz` and issuance closed, while the
  new ACTIVE signer issues a certificate verified by `ca_key_id` and OpenSSH
  `Signing CA:` fingerprint; the signer guard serializes check+sign with
  `ca-admin` deprecate/revoke on the shared trust advisory lock. Target sshd
  trust convergence/contraction is an operator check on artifacts derived from
  the HTTP bundle because the frozen v1.5 contract has no client
  bundle-watermark report API; production KMS/HSM automatic key swap remains an
  operator follow-up in `TODO.md`. T151 itself does not satisfy the contract
  performance baseline §5 rerun/cite gate; the historical T154 evidence
  predates T151 and failed thresholds. T164 official staged S0→S1→S2
  acceptance later PASSED on 2026-12-27 on merged `c4d574e` /
  `contract-v1.5.3` (S2 3/3 rounds; see `docs/performance-testing.md`), after
  T171/T172 fixed the stale query-plan defects exposed by the VM diagnostics.

Target sshd configures `RevokedKeys /etc/ssh/revoked_keys` and its entrypoint
initializes a valid empty KRL before any sync, so initial logins work and a
synced KRL immediately fences revoked serials. Like the other scripts it cleans
up its isolated project/volumes and temporary keys on success/failure/interrupt,
fails closed on missing host tools/contract pin, and is run twice by CI with
fixed isolated ports. See [`E2E-COVERAGE.md`](E2E-COVERAGE.md) for the assertion
matrix and client/CI boundaries.

### Audit hash-chain, WORM export and offline verifier E2E

```bash
scripts/audit-export-e2e.sh
```

The T153 script starts a fresh isolated compose project (same topology and
cleanup contract as the smoke), enrolls a GUI device with a T147 one-time token
over HTTPS/mTLS, creates real CA-originated `REQUEST_RECEIVED` audit events
through `POST /v1/certificates`, uploads signed device audit batches containing
BreakGlass activation success/failure and timing-invalid per-event rejections,
replays the batch idempotently, and exports the chain with `ca-audit-export`
(baked into the compose CA image together with `ca-audit-verify`) to a private
0700 local temporary directory mounted into the one-shot container. The export
process runs with the invoking host UID/GID, so the 0600 export files remain
host-owned and readable by the non-root CI host user. A
host-side Python check independently verifies manifest ordering, SHA-256
sidecars, file headers/anchor/head, canonical bytes and batch_hash/signature
metadata fields, record-hash chain recomputation, accepted event ID order and
activation projection; the offline verifier commands then run with
`-device-key-dir`, explicit start anchors for non-genesis files and an
independent Postgres chain-head expectation, recomputing device signatures,
batch membership and `rejected_event_ids` legality, including fail-closed
tamper cases (event payload, header metadata/unknown fields, signature,
rejected metadata and sidecar). All keys, tokens, audit exports and the compose
project/volumes are removed on exit (unless
`SSHCA_COMPOSE_KEEP=1` keeps the compose project for debugging; the host temp
directory is still removed). Export evidence may be copied to the dedicated NAS
evidence directory by an operator; Postgres data/WAL and credentials never go
to NAS or the repository. The compose workflow runs this E2E alongside the
zero-to-deploy smoke.

## Configuration

- `ca.env`: committed non-secret CA configuration sample (listen address, TLS
  and device-CA file paths, signer backend/key id, mock OpenBao/IdP URLs,
  policy path, TTL/poll settings). Do not add passwords, tokens, private keys or
  HMAC secrets.
- `policy.yaml`: committed development policy sample. Target group
  `compose-dev-targets` matches the mock IdP/CMDB attributes `dev` and
  `team-a`, so it exercises `SSHCA_POLICY_ATTRIBUTE_URL`. Target group
  `compose-two-person-targets` requires two approvals routed to
  `compose-two-person-primary` with two secondary routed devices (one
  different Subject) for the two-person E2E scenario.
- `policy-single-device.yaml`: explicit `single_device_mode: true` policy used
  by the E2E script via `SSHCA_COMPOSE_POLICY_FILE` to verify the audited
  `SINGLE_DEVICE_EXCEPTION` with `required_approvals=1`.
- `policy-trust-lifecycle.yaml`: T151 acceptance policy (same target groups,
  `break_glass_allowed: true`) used by `scripts/trust-lifecycle-e2e.sh` to
  exercise real BreakGlass cache issuance and device-revocation clearance.
- Compose CA service environment overrides for E2E:
  `SSHCA_COMPOSE_SIGNER_KEY_ID` / `SSHCA_COMPOSE_OPENBAO_KEY_NAME` select the
  configured signer key id and mock OpenBao named key when the E2E recreates
  the CA container on the new ACTIVE key (defaults: `compose-dev-ca` / `ca`);
  `SSHCA_COMPOSE_EXPIRY_INTERVAL_SECONDS` /
  `SSHCA_COMPOSE_CLEANUP_INTERVAL_SECONDS` /
  `SSHCA_COMPOSE_REQUEST_RETENTION_SECONDS` speed up the background
  expiry/retention workers for the cleanup race (defaults match the CA service
  defaults: 15s / 3600s / 86400s).
- Runtime-only generated files live in separate least-privilege local Docker
  volumes (never committed, never in the repository):
  - `ca-secrets` (mounted read-only at `/run/sshca` only by `ca`):
    `token-hmac-secret`, `server-ca.pem`, `tls.crt`/`tls.key`,
    `device-ca.crt`/`device-ca.key`. CA private keys and dev CA material are
    never mounted into Postgres, the mock services, or `ca-bootstrap`.
  - `postgres-secret` (mounted at `/run/sshca-postgres` read-only by
    `postgres`, `ca` and `ca-bootstrap`): `postgres-password`.
  - `openbao-token` (mounted at `/run/sshca-openbao` read-only by
    `mock-openbao` and `ca`): `openbao-token`.
  - `idp-token` (mounted at `/run/sshca-idp` read-only by `mock-idp` and
    `ca`): `idp-token`.
  - `ca-trust` (published by `ca-bootstrap`, mounted read-only by
    `target-sshd`): public `ca.pub`.
  `ca-entrypoint.sh` reads only the corresponding directories and exports
  values as environment variables into the container process; `ca-dev-init`
  is idempotent while the volumes exist and fails closed on symlinks,
  directories, empty/partial/malformed files or wrong file modes (remove the
  volumes with `down -v` to regenerate).
- `mock-openbao` persists its development Ed25519 seed in the local
  `openbao-data` volume (`/data/ed25519.key`), not in the repository.
- Override local ports with `SSHCA_COMPOSE_CA_PORT`,
  `SSHCA_COMPOSE_PG_PORT`, `SSHCA_COMPOSE_OPENBAO_PORT`,
  `SSHCA_COMPOSE_IDP_PORT`, `SSHCA_COMPOSE_SSH_PORT`; CI sets fixed isolated
  loopback ports in `.github/workflows/compose-smoke.yml`. Override the
  compose project name with `-p` or `SSHCA_COMPOSE_PROJECT`.
- Resource limits are set for the local/CI Compose development stack
  (Postgres 512 MiB, CA 256 MiB, bootstrap 128 MiB, Target sshd 128 MiB,
  mocks/init 64 MiB each); the separate load harness uses the contract
  reference budgets documented in `docs/performance-testing.md`.

## Cleanup

```bash
export PROJECT=sshca-demo   # same project name as the stack being removed
docker compose -p "$PROJECT" -f compose.yaml \
  down -v --remove-orphans
```

`-v` removes the `postgres-data`, `openbao-data`, `ca-secrets`, `ca-trust`,
`postgres-secret`, `openbao-token` and `idp-token` local volumes, so generated
dev secrets/keys and database state are discarded.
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
  secrets at runtime with no committed values and no committed private keys.
  Each consumer mounts only its own secret volume. These certificates are not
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

- **Build cannot find `sshca.local/contract` / `../sshCA-center` or pin check
  fails**: check out `wuyuzaddd/ssh-ca-center` at the pinned tag as a sibling
  of this repo (`../sshCA-center`), or export
  `SSHCA_CONTRACT_DIR=/absolute/path` pointing at it, and verify with
  `python3 scripts/check_contract_pin.py --contract-dir "$SSHCA_CONTRACT_DIR"`.
  In CI the public contract checkout is linked to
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
- **`ca-bootstrap` exits non-zero**: logs include `ca-bootstrap: ...`.
  `ca-admin key add` exit code `1` usually means mock OpenBao is not reachable
  or the fetched public key could not be imported. Remove volumes with
  `down -v` and restart from zero; do not edit `ca_keys` manually.
- **Conflicting `key_id` with different key material (stale mixed volumes)**:
  `ca-admin key add` exits `3` whenever the `key_id` is already present, even
  if the stored public key differs—it never replaces the existing key—and
  `ca-bootstrap` treats exit `3` as already registered for idempotent restarts.
  If `postgres-data` is reused while `openbao-data` is removed/recreated (or
  volumes are mixed across runs, compose projects or checkouts), the CA trust
  bundle keeps the old key while `/trust/ca.pub` gets the new key for the same
  `key_id`. That mismatch is rejected by `scripts/compose-smoke.sh` (it fails
  the Target trust-key check and is not a success). Reset all volumes with
  `down -v` and restart from zero; partial volume resets are not supported.
- **`ca-init` exits non-zero**: `ca-dev-init` rejects symlinks, directories,
  wrong file modes and empty/partial/malformed runtime files in an existing
  volume. Remove volumes with `down -v` and restart from zero.
- **Port already in use**: set the `SSHCA_COMPOSE_*_PORT` variables or use
  `scripts/compose-smoke.sh`, which selects distinct free loopback ports
  automatically (CI uses fixed isolated ports).
- **TLS certificate verification errors**: use the generated
  `/run/sshca/server-ca.pem` from the `ca` container as `--cacert`; the dev
  server certificate includes SANs for `ca`, `ca-service`, `localhost` and
  `127.0.0.1`. Do not disable verification when testing mTLS behavior.
- **Target sshd unreachable or rejects the CA**: verify
  `docker compose ... exec target-sshd sh -c 'grep TrustedUserCAKeys /etc/ssh/sshd_config; wc -c /trust/ca.pub'`
  and ensure `ca-bootstrap` completed. `/trust/ca.pub` must match the public key
  in `/v1/ca/public-keys`; a mismatched key usually means the `openbao-data`
  and `ca-trust`/`ca-secrets` volumes came from different runs—reset with
  `down -v`.
- **Enrollment token rejected**: enrollment tokens are single-use,
  device/client-type/Subject-bound and expire after `--ttl`. Re-issue with
  `ca-admin enrollment-token issue`; do not reuse a token captured from logs
  (do not log it in the first place).

## Upgrade and rollback

Operational details (PostgreSQL backup, same-schema image rollback limits,
no automatic rollback, production sample, honest performance/manual-gate
status) are documented in [`../../docs/deployment.md`](../../docs/deployment.md).
The production non-secret configuration sample is
[`../production/ca.env.example`](../production/ca.env.example); mock OpenBao
and mock IdP remain development-only boundaries.

- **Upgrade**: back up Postgres locally with `pg_dump` (0600 file, never on
  NAS), check out the new CA commit with the pinned contract checkout, keep
  local `postgres-data` and secret volumes, then (same `$PROJECT` as the
  running stack):

  ```bash
  export SSHCA_CONTRACT_DIR=/path/to/ssh-ca-center
  export PROJECT=sshca-demo
  docker compose -p "$PROJECT" -f compose.yaml up -d --build
  ```

  Postgres migrations are forward-only and idempotent; startup applies them
  before serving. Preserve audit-chain rows, entitlements, revocations and
  device identities. `scripts/compose-smoke.sh` and
  `scripts/upgrade-rollback-smoke.sh` run isolated fresh projects/volumes/ports
  and **do not validate the upgraded live stack**. After upgrading the live
  stack, verify it directly: `/healthz`=`ok` and `/readyz`=`ready`, authenticated
  mTLS bundle/KRL reads using the existing enrolled device files, the latest
  `schema_migrations` version and device/`audit_chain` head in Postgres, and a
  live `ca-audit-export -action export` + `-action verify` inside the CA
  container (exact commands in [`../../docs/deployment.md`](../../docs/deployment.md)
  §4 Upgrade step 3).
- **Rollback**: there is no automatic rollback of migrations. Same-schema
  image rollback runs a genuinely previous image on the existing volumes only
  when its schema is compatible and verifies `/readyz`, device mTLS,
  bundle/KRL and audit-chain head. For a schema-incompatible upgrade, restore
  the pre-upgrade backup into a fresh Postgres volume before starting the
  previous image (this discards post-backup changes by design). Never mix
  volumes from different runs; reset with `down -v`.

`scripts/upgrade-rollback-smoke.sh` verifies the Compose-compatible path on an
isolated fresh project (per-run unique image tags/ports/volumes, cleanup on
success/failure/interrupt): zero-deploy + enrollment, a deterministic
previous-schema fixture (migrations 0019–0026 reverted after `ca-admin
storage-legacy` converts compact rows back to legacy columns, so schema is at
the previous release boundary 0018 while preserving data and a pending request),
pre-upgrade `pg_dump` backup (DSN passed via a temporary 0600 mounted file, not
host args/inspect env), the current image applying the real forward migrations
0019–0026 (including `append_seq`, secondary-route backfill, the T161 shared
issuance trust lock function and T163 compact storage/export-range backfill)
while preserving device/bundle/KRL/audit state, pre/post-upgrade audit events
verified offline with `ca-audit-verify`/`ca-audit-export -action verify` (the
smoke waits up to 30 s after each schema-0026 certificate request for the
asynchronous background audit linker to leave no unlinked rows with
`chain_seq = 0`, failing clearly on timeout, before capturing the chain head),
scratch restore of the backup, and live restore/restart rollback back to the
pre-upgrade state. No previous v1.0.0 release image exists yet, so it does not
rebuild/retag an identical image as a "previous" release and does not verify
arbitrary schema downgrade, previous-binary same-schema rollback, or production
KMS/HSM key swap; it does not claim production upgrade safety.

T162 (`wuyuzaddd/ssh-ca-center#182`, audit-chain linker decoupling) adds no
migration: the existing `0019` `append_seq`/`append_pos` columns and partial
unlinked index support the background linker, and crash-left unlinked rows are
recovered by `Migrate`/`BackfillAuditChain` plus the linker startup pass.
T163 adds immutable migration `0026_s13_audit_storage_compaction.sql` (compact
internal payload/response/canonical columns, drop `audit_events_batch_idx`,
range-level export state in `audit_export_ranges`) with idempotent
`BackfillAuditStorage`; migration `0025` stays reserved and is not created in
this branch, and the upgrade smoke fixture/latest-migration assertions above
track current latest `0026`.

**Release status (honest):** T164 official staged S0→S1→S2 acceptance PASSED
on 2026-12-27 on merged CA
`c4d574ef35032c70848f4f704534f277854a0210` / `contract-v1.5.3` (final
`integration/s13` `687b19d242444558b67c9102e59a3b13612ab423` includes T171 PR
https://github.com/wuyuzaddd/ssh-cert-authority/pull/20, T172 PR
https://github.com/wuyuzaddd/ssh-cert-authority/pull/21 and T164 docs PR
https://github.com/wuyuzaddd/ssh-cert-authority/pull/22; T169
budgets/tune/durability preserved). S2 50k passed 3/3 rounds: 299,998/
299,998/299,997 legal requests, 0 failed/5xx, 999.993/999.993/999.990 req/s,
5,000 audit events/s, 1.8M events accepted/exported per round with zero
timeout/loss/duplicate/error, `export_verified=true`, chain head 1,980,000,
interactive p95/p99 14.549/24.212, 15.954/26.381, 13.257/21.483 ms, audit
p95/p99 53.675/72.682, 55.987/88.990, 48.977/77.460 ms, ETag/cleanup PASS,
PG RSS ≤3,489,660,928 B < 3,758,096,384 B, PG CPU 2.91/3.27/2.95 of 4.0,
storage 6,092,086,485–6,095,846,613 B < 6,442,450,944 B; S2 report SHA-256
`757a480d439adfbf0ded07d2ff2d436be9b9cf14ad615677a52b9bf3e52a80b0`, summary
`68d5b6aa0f1fe642c690d7524430c20827e20db2c93ad04f75fbf239d2678b03`; host
compact evidence
`/data/sshca-loadtest/evidence/t164-official-*-20261227T080211Z/` (S0 PASS
30k/250 req/s/1,250 audit/s, S1 PASS 59,999/499.992 req/s/2,500 audit/s).
Historical T154/T157/T160 and early T164 failures/diagnostics were fixed by
T171/T172 query-plan cache fixes before that pass. S3 100k has not been run
and requires explicit user confirmation; S4 200k remains a non-blocking
stretch; no S3/S4 acceptance is claimed. T156 final closeout
verification/handoff and CI/PR-merge disposition are recorded in local
`.scratch/s13-handoff.md` and
https://github.com/wuyuzaddd/ssh-ca-center/issues/175 (do not claim a future
T156 branch CI run). Production KMS/HSM auto key swap remains an operator
follow-up; real target-host sshd and real CA+client BreakGlass manual gates
are not executed by Compose/CI; macOS remains deferred/manual and not claimed
green; Android S14 not started; Emergency CA is optional product v1.1 scope
(not a contract version/no endpoints).
