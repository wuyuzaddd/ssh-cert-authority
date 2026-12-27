# /v1 CA service (S1 foundation + S2 devices + S5 certificate/approval API)

This fork keeps the upstream `ssh-cert-authority` code for signer/certificate
encoding reuse, and adds a separate `/v1` service under `cmd/` and `internal/`.
The legacy `/cert/requests` API is **not** restored.

S2 is implemented: `POST /v1/devices/enroll` and
`POST /v1/devices/{device_uuid}/revoke`, one-time enrolment tokens, the internal
device mTLS CA, short-lived device tokens, approval-capability lifecycle and
revocation-to-KRL bookkeeping.

S5 is implemented: `POST /v1/certificates`, `GET /v1/certificates/{id}`,
`GET /v1/approvals/pending`, `GET /v1/approvals/{id}` and
`POST /v1/approvals/{id}/decision`, including policy evaluation, TTL clamping,
approver routing/fallback, optimistic-concurrency decisions, ETag/long-poll
status, and online signing through the S4 issuer.

S12 BreakGlass is implemented against `contract-v1.5.0`: entitlement management
(T133) via `POST /v1/break-glass/entitlements`,
`GET /v1/break-glass/entitlements/{entitlement_id}` and
`POST /v1/break-glass/entitlements/{entitlement_id}/revoke`, plus cache
certificate issuance/renewal, atomic cache persistence and revocation/KRL
integration (T134) through the existing `POST/GET /v1/certificates` endpoints.
`BREAK_GLASS_ACTIVATION` audit ingestion, per-event timing validation and
signed-batch WORM export are implemented (T135/T139/T140).

## Layout

```text
cmd/ca-service        process entrypoint: migrate, HTTP/TLS server, expiry/device workers
cmd/ca-migrate        apply embedded migrations and exit
cmd/ca-admin          management CLI: CA keys, bundles/KRL export and one-time enrollment tokens
cmd/ca-audit-verify   offline verifier for the S7 audit hash chain JSONL export
internal/admin        S6 management planner and dry-run checks
cmd/ca-audit-export   S7 audit WORM export/retry, retention purge and verification worker
internal/api          contract-shaped HTTP routing; S2/S5/S12 handlers
internal/audit        audit event model + WORM/SIEM hook boundary
internal/config       environment configuration
internal/deviceca     internal X.509 device CA for mTLS client certificates
internal/devicetoken  HMAC-SHA256 device/admin/approver JWTs bound to the mTLS fingerprint
internal/domain       request aggregate, state machine, approvals, devices, idempotency
internal/policy       PolicyProvider: YAML rules, optional OPA, IdP/CMDB attributes
internal/signer       Signer interface (S4)
internal/store/postgres  Postgres repository + embedded migrations
internal/store/memory    in-memory repository for unit tests
```

Device wire DTOs are imported from the frozen contract module
`sshca.local/contract` (local `replace` to `../sshCA-center/models/go`). Do not
add a second hand-written set of device transport structs; see
`sshCA-center/docs/CONTRACT-VERSION.md`.

## Signer (S4)

`internal/signer` implements the CA signing boundary and OpenSSH user
certificate assembly. It does not expose HTTP and is not wired into
`cmd/ca-service` until S5.

| Backend | Use | Notes |
|---|---|---|
| `file` | development only | OpenSSH/PEM private key on disk; requires `DevMode` |
| `ssh-agent` | development only | Select a key by SHA256 fingerprint or comment; requires `DevMode` |
| `openbao-transit` | production (preferred) | Fetches the public key at startup; signs via Transit |
| `gcp-kms` | production (retained) | Wraps the upstream GCP KMS signer |

PKCS#11 is intentionally **not** exposed as a backend value until a real
implementation exists; `Backend("pkcs11")` is rejected as an unknown backend.

`signer.Open` fails closed for `file`/`ssh-agent` unless `Config.DevMode` is
explicitly true. Signing failures are classified as `KMS_UNAVAILABLE`,
`KMS_POLICY_DENIED`, `SIGNING_TIMEOUT`, `INVALID_PUBLIC_KEY` or
`INTERNAL_ERROR` so S5 can map them to the contract failure/problem codes.

`signer.Issuer` enforces `KeyID=sshca:<RequestID>`, ValidAfter=`now-30s`,
ValidBefore=`now+TTL`, standard TTL ≤60 minutes, BreakGlass TTL ≤7 days,
BreakGlass single-principal/no-forwarding, and rejects UUID principals. Tests
include `ssh-keygen -L` parsing for Ed25519 and ECDSA P-256.

## Devices (S2)

`POST /v1/devices/enroll` accepts a one-time opaque enrolment token plus a
PKCS#10 CSR. Only the token's SHA-256 hash is stored; consumption is a single
atomic `UPDATE ... WHERE used_at IS NULL AND expires_at > now`. A replay is
rejected. The CSR's requested subject is ignored: the internal device CA fixes
the certificate CN to the server-supplied device UUID and binds the device token
to the SHA-256 of the DER certificate.

One-time enrolment tokens are provisioned out of band by
`ca-admin enrollment-token issue` (see “Enrollment token bootstrap” below).
The frozen contract exposes **no HTTP admin endpoint** for token issuance.
`enrollment_tokens.created_by` records the operator/automation that issued the
token; the plaintext token is never stored, logged, audited or included in
error messages. Production issuance remains an MDM/CMDB responsibility delivered
through the same out-of-band operator path.

- Subject binding (`HUMAN`/`SERVICE`, owner rule) and `client_type` come from
  the enrolment token (the MDM/CMDB pre-provision record), not from the client
  request. The body values may only confirm them; any mismatch is
  `DEVICE_MISMATCH`. A client cannot enrol as another Subject or upgrade a
  headless token to a GUI device.
- `approval_capable` is computed server-side as
  `token.client_type.IsGUI() && policy.AllowsApprovalCapability(...)`. Only
  `WINDOWS_GUI`, `LINUX_GUI` and `ANDROID_GUI` are eligible; `LINUX_HEADLESS`
  is always false and policy can never grant it. The request body cannot set
  `approval_capable`.
- The built-in YAML policy exposes `approval_capability.allow` (default
  `true`). Setting it to `false` still allows GUI enrolment but stores the
  device with `approval_capable=false` and records
  `approval_capability_policy_id` / `approval_capability_reasons` in the
  `DEVICE_ENROLLED` audit event. A policy provider error also fails closed
  (`approval_capable=false`).
- The capability-policy input contains only token/registry-derived fields
  (`device_uuid`, `subject_uuid`, `subject_type`, `client_type`). The enrolment
  body `platform` is registration metadata and is never passed to the policy,
  so a forged body platform cannot change approval capability.
- Device, admin and approver tokens share claim construction but not lifetimes
  (`devicetoken.TTLs`). `SSHCA_APPROVER_TOKEN_TTL_SECONDS` defaults to `300`;
  admin tokens stay at a fixed 15 minutes, so an approval session can no longer
  inherit the admin lifetime. Device and approver token verification share one
  constant-time fingerprint comparison (`securecompare.FingerprintEqual`).
- Approval-capability changes are auditable: `DEVICE_ENROLLED`,
  `DEVICE_REVOKED` and `APPROVAL_CAPABILITY_REVOKED` record
  `approval_capable`, the stored `subject_uuid`/`subject_account`, and
  `approver_token_ttl_seconds` (the lifetime that applies to that capability).
- `POST /v1/devices/{uuid}/revoke` requires `adminToken` and, when TLS is
  configured, a peer device certificate. It clears approval capability, marks
  the device revoked, queues every unexpired certificate serial (including
  BreakGlass cache entries) into `pending_revocations`, clears the cache and
  writes a `CERTIFICATE_REVOKED` audit event per newly queued serial plus an
  internal `device_events` management record.
- Revoked devices are rejected by `AuthenticateDevice` (token + fingerprint)
  and by the TLS `VerifyConnection` hook, so both the device token and the mTLS
  certificate stop working.
- A sweeper drops approval capability after 60 days without an approval or
  30 days without a heartbeat. `last_seen_at` / `last_approval_at` are updated by
  S5 via `AuthenticateDevice` / `RecordApprovalActivity`.
- S2 only records KRL intent; S6 generates the OpenSSH KRL binary. S12/T134
  populates `break_glass_cache` on real break-glass issuance; S2 clears it on
  device revocation.
- Standard issuance (initial and renewal requests alike) acquires the same
  per-device authority lock as revocation inside the `MarkIssued` transaction,
  reloads the request and revalidates the initiating device. If the initiating
  device is missing or revoked (or revocation commits first), an approved
  request (including one approved after revocation) becomes terminal `FAILED`
  with the contract `INTERNAL_ERROR` failure (`retryable=false`) and an
  `ISSUANCE_FAILED` audit event, writing no certificate and no KRL queue row.
  If issuance commits
  first, the revocation transaction runs afterwards and queues the new serial
  for the KRL. This closes the concurrent issuance/renewal-vs-revocation gap;
  BreakGlass cache issuance already had the same lock/revalidation ordering
  (T134). There is no wire/error-code change; the semantic change affects only
  the internal `MarkIssued` commit path (including an added advisory lock and
  reload/device lookup on the issuance hot path on real Postgres). The
  performance deviation is recorded in `docs/performance-testing.md` against
  `contract-v1.5.3` `docs/performance-baseline.md` (current pin; T169 aligned
  the harness environment/budgets/paths with the T167 VM reference and
  `contract-v1.5.3` staged budgets, using a 3.25 GiB/3328m Postgres container
  cap under the unchanged 3.5 GiB RSS budget) and requires the baseline rerun
  before a performance claim.
- The configured signer-key guard (`internal/trustguard`, wired in
  `cmd/ca-service`) checks that the configured key is registered `ACTIVE`, is
  within its `not_before`/`not_after` trust window, and matches the signer
  public key material in `ca_keys` both for `/readyz` and before every issuer
  call. Issuance performs the guard check and signer call inside one
  transaction holding the **shared** trust advisory lock
  (`pg_advisory_xact_lock_shared(1397966915)` via
  `sshca_lock_trust_and_get_ca_key`, migration `0024`), while `TrustService`
  CA-key/bundle/KRL/trust mutations keep the exclusive
  `pg_advisory_xact_lock(1397966915)` (`LockTrust`). The same transaction-scoped
  lock stays held through key validation, the signer call and commit/rollback:
  concurrent issuance transactions overlap instead of serializing on one global
  queue, an exclusive deprecate/revoke/rotation still waits for every in-flight
  signer to finish before committing, and after it commits new issuance reads
  the new key state and fails closed for the old/revoked/deprecated key.
  Migration `0024_s13_shared_trust_lock.sql` replaces only the body of the
  existing helper with the same signature/return shape/single-call snapshot
  semantics; published `0023` is unchanged. No wire/API/error/certificate/
  audit semantics or thresholds changed. The sign transaction takes only the
  trust lock, while `MarkIssued` takes device/entitlement locks separately
  afterwards, so there is no lock-order inversion or deadlock. Signer
  failure/timeout/context cancellation/DB error rolls back and releases the
  shared lock without writing issuance state. This lock/transaction work still
  means T151/T161 themselves explicitly do **not** satisfy the contract
  `docs/performance-baseline.md` §5 rerun/cite gate; the historical T154
  reports predate T151/T161. Final staged acceptance was later recorded by
  T164 official S0→S1→S2 PASS on 2026-12-27 on merged `c4d574e` /
  `contract-v1.5.3` (S2 50k 3/3 rounds; see docs/performance-testing.md and
  `TODO.md`), after T171/T172 fixed the stale query-plan defects. Profile and
  budget background retained for traceability: contract-v1.5.3 pin; S0-S4
  current target S2 50k where profiles were aligned by T160 under
  contract-v1.5.2 and T169 aligned environment/budgets/local-path rules to
  contract-v1.5.3 (including the 3.25 GiB/3328m Postgres container cap under
  the 3.5 GiB budget); T169's second non-official single-round VM diagnostic on
  `804b192` (`stage2-50k
  --rounds 1`, host evidence
  `/data/sshca-loadtest/evidence/t169-vm-diag2-stage2-50k-20261220T120016Z/`,
  `report.json` SHA-256
  `1e7a5e717d87646a08c47a116266f7ffea4a277b0eab02330ff8b9c118c5747b`) passed
  all assertions with PG peak 3,489,697,792 B < 3,758,096,384 B, storage
  6,096,469,205 B < 6,442,450,944 B and zero audit timeout/loss/errors;
  T171 (`https://github.com/wuyuzaddd/ssh-ca-center/issues/191`) fixes `FindExistingAuditEvents` to plan
  freshly per call with `pgx.QueryExecModeDescribeExec` after confirming the
  cached named statement kept a stale empty/small-table generic `Seq Scan on
  audit_events` plan (T164 R2/R3 timeouts; T171 monitor PID472/PID496), with
  unchanged SQL/classification/error semantics and no schema/index/wire/
  threshold/durability changes; pre-fix `auto_explain` VM evidence confirms
  the stale Seq Scan (`t171-ae-aborted-stage2-50k-20261227T055404Z`, PID152
  max 3,727 ms, cancel 06:09:31.971, 500-event loss) and exposed linker
  full-sweep/idempotency stale plans tracked by T172
  (`https://github.com/wuyuzaddd/ssh-ca-center/issues/192`). T172 sets
  `plan_cache_mode=force_custom_plan` on every `openStore` pooled session
  (`Open`/`OpenWithMaxConns`/`OpenWithoutBackgroundLinker`), keeps pgx named
  statement cache and T171 `DescribeExec`, and changes no SQL/schema/migration/
  index/wire/API/contract/threshold/durability/T169 budget (`cmd/ca-admin`
  pools out of scope); deterministic T172 integration tests fail before on
  base `bb887e0` and pass after. Mandatory fixed-code VM 3-round `stage2-50k`
  diagnostic with targeted three-query plan capture for T171+T172 PASSED
  (non-official evidence
  `/data/sshca-loadtest/evidence/t172-vmdiag-stage2-50k-20261227T071654Z/`,
  report SHA `9bf09b2d...`, 3/3 rounds passed, 1.8M accepted/exported, zero
  timeouts/loss, PG CPU 3.24/3.46/3.78 cores, targeted plans Index Only Scan
  `audit_events_pkey`/Index Scan `audit_events_unlinked_idx`/Index Scan
  `idempotency_keys_pkey` with `generic=0 custom=7`); T172 merged PR
  https://github.com/wuyuzaddd/ssh-cert-authority/pull/21 at
  `c4d574ef35032c70848f4f704534f277854a0210`; official staged acceptance
  executed by T164
  (`https://github.com/wuyuzaddd/ssh-ca-center/issues/184`) PASSED on
  2026-12-27 on `c4d574e` / `contract-v1.5.3` (S0 5k, S1 20k, S2 50k 3/3
  rounds; see docs/performance-testing.md); S3 100k not run pending explicit
  user confirmation; S4 200k legacy stretch non-blocking; no S3/S4 capacity is
  claimed. T161's local same-host
  decision microbenchmark (fixed 31 ms signer, 48 decisions, 8 concurrent clients;
  saved diagnostic logs `/tmp/opencode/t161-perf-baseline.log` and
  `/tmp/opencode/t161-perf-shared.log`) recorded exclusive 0023 baseline runs
  at 24.79/28.42/27.92 req/s and shared 0024 runs at
  73.78/48.78/37.10 req/s (host-load variance; 0 failures, every shared run
  above baseline, first clean run ~2.6-3.0x baseline); this is supporting
  evidence only, not a replacement for T164.

Device-management audit events (`DEVICE_ENROLLED`, `DEVICE_REVOKED`,
`APPROVAL_CAPABILITY_REVOKED`) are stored in `device_events`, not in the frozen
`AuditEvent` enum. See `TODO.md` for the contract gap.

## State machine

```text
PENDING ──approve──▶ APPROVED ──MarkIssued──▶ ISSUED
   │                     └────MarkFailed──▶ FAILED
   ├──deny──────────────▶ DENIED
   ├──approval deadline─▶ EXPIRED
   └──cancel────────────▶ CANCELLED
```

`revision` increments on every accepted mutation and drives optimistic
concurrency. `required_approvals` may be 0/1/2; two-person approval requires two
distinct Subject UUIDs and is incompatible with `SINGLE_DEVICE` mode.
`SINGLE_DEVICE` mode requires exactly one approval. `required_approvals=0` is an
auto-sign candidate only when policy sets `auto_sign_allowed=true` **and** a
valid LocalGrant assertion is verified (see below); zero approvals never issue
a certificate on their own.

### Approval trust chain (T10)

Every decision (`POST /v1/approvals/{request_id}/decision`) requires a
device-signed assertion by default (policy `require_approval_assertion=true`);
a stolen approver token alone cannot decide. The contract field stays optional
so a deployment can set `require_approval_assertion=false`; an assertion that
is presented is still verified, and `authenticated_at` freshness is always
enforced.

- The approver account, Subject UUID, device and auth method come from the
  authenticated approver token plus the registered device record. Body
  `approver.account`, `hostname`, `ip` and `auth_method` are display-only and
  never override audit identity.
- Only devices enrolled as a GUI client with `approval_capable=true` may list
  or decide approvals. A headless or policy-demoted device gets `403`.
- The canonical signed payload is UTF-8
  `request_id + "\n" + decimal(expected_revision) + "\n" + decision`.
  `approver.assertion` is standard base64 of the detached signature (Ed25519,
  ECDSA P-256/384/521 with SHA-256, or RSA PKCS#1 v1.5 with SHA-256, key size
  2048+), verified with the PKIX public key the device enrolled through its CSR
  (`devices.signing_public_key_pem`).
- Missing or invalid assertions return `403 FORBIDDEN` with
  `errors[].code=ASSERTION_REQUIRED` / `ASSERTION_INVALID`; a stale/future
  `approver.authenticated_at` (5 minute window, 30 second skew) returns
  `403 FORBIDDEN` with `errors[].code=ASSERTION_EXPIRED`. When policy disables
  the assertion gate, a missing assertion is accepted but an invalid one is
  still rejected, and the freshness check still runs. The frozen
  `problem.schema.json` enum has no `ASSERTION_*` top-level codes, so the
  stable contract code stays `FORBIDDEN` and the precise code is carried in the
  standard field-error array. A stale body `expected_revision` still returns
  `409 REVISION_CONFLICT`.
- `APPROVAL_GRANTED`/`APPROVAL_DENIED` audit records `Approver_UUID`,
  `Approver_Account`, `Approver_Device_UUID`, `Approval_Method`, `reason`,
  `Approval_Assertion_Verified` and `Approval_Authenticated_At`. The
  assertion flag is written for every approval, including `false` on the
  policy-gated token-only path.
- Devices enrolled before migration `0006_s5_device_signing_key.sql` have no
  registered signing key and fail closed until re-enrolled.

### LocalGrant auto-sign (T11)

`required_approvals=0` issues without a human only when all three hold: the
policy returns `auto_sign_allowed=true`, the request carries `local_grant`, and
the CA verifies that grant (`internal/localgrant`). The signed payload is UTF-8
`grant_id|device_uuid|process_identity|target_uuid|principal|public_key_fingerprint_sha256|issued_at|expires_at`,
with timestamps canonicalized to UTC and rendered as `time.RFC3339Nano`
(`2026-12-09T08:00:00Z`). The signature is standard base64 of a detached
signature verified with the enrolled device key
(`devices.signing_public_key_pem`) — the same key used for approval assertions.

Verification rejects a grant when:

- the signature is missing or does not cover the canonical payload;
- `device_uuid` is not the authenticated device;
- `target_uuid` is not the request `Target_UUID`;
- `principal` is not the request's single principal (multi-principal requests
  cannot be satisfied by one grant);
- `public_key_fingerprint_sha256` is not the request public key's SHA256
  fingerprint;
- `process_identity` is empty or outside the contract limits (it is bound by
  the signature; the CA has no server-side process registry). In v1 this field
  is client-enforced: the GUI only reuses a grant for the same process
  instance, and the CA cannot attest the process. Strong OS/TPM process
  attestation is a v2 item;
- `expires_at - issued_at` is outside the server-enforced 1–1440 minute
  (inclusive) window. Exactly 1 minute and exactly 1440 minutes are accepted;
  59 seconds and 1441 minutes are rejected with `LIFETIME_INVALID`. The bound
  is derived from the signed timestamps, so a client cannot turn a remembered
  authorization into a long-lived credential;
- the grant is expired, or `issued_at` is in the future beyond the 30 second
  clock skew.

A rejected grant returns `403 FORBIDDEN` with `LOCAL_GRANT_INVALID` plus a stable
subreason in the detail (`EXPIRED`, `DEVICE_MISMATCH`, `TARGET_MISMATCH`,
`PRINCIPAL_MISMATCH`, `FINGERPRINT_MISMATCH`, `SIGNATURE_MISSING`,
`SIGNATURE_INVALID`, `LIFETIME_INVALID`, `NOT_YET_VALID`, `MALFORMED`). The
request is persisted as `DENIED` and the audit outbox records `Grant_ID` and
`Local_Grant_Status=REJECTED:<reason>`.

A valid grant never widens policy: the policy TTL cap still applies, a policy
`DENY` still wins, and single-device/two-person rules are unchanged. On success
the request is auto-approved, signed and issued; `APPROVAL_GRANTED` carries
`Grant_ID`, `Grant_Type=LOCAL_GRANT`, `Auto_Sign=true` and
`Remembered_Authorization=true`, followed by `CERTIFICATE_ISSUED`. The CA cannot
observe a client restart or screen lock; the client must drop the grant on
restart/lock and present a new signature, and a changed process identity no
longer matches a previously signed grant.
### Two-person approval and policy-gated fallback (T12)

- `required_approvals=2` keeps the S1 rule: two distinct Subject UUIDs and at
  least one non-initiator. The second approval is additionally gated by the
  policy-routed approver set, not by GUI capability alone.
- The first decision must come from the request's primary routed device, or a
  fallback GUI after the policy window: same-Subject devices by default, and
  for a `SERVICE` request also devices owned by `Subject_Owner_UUID`. A
  different-Subject GUI cannot jump in as the first signature.
- The second approver must be in `Decision.ApproverDeviceUUIDs` (persisted as
  `approver_device_uuids`, primary first). That set combines the primary route,
  every matching `approver_routing.rules[]` device and explicit
  `approver_routing.secondary_device_uuids`. An unlisted GUI gets `403`. The
  fallback window never widens this set, so neither a same-Subject nor a
  SERVICE-owner fallback device can fill the second slot unless policy routed
  it (rule 20 / T12 unchanged).
- `approver_routing.fallback_enabled` (default true) is the kill switch for the
  fallback window. When false, a non-routed same-Subject (or SERVICE-owner)
  device is rejected with `403` even after `fallback_after_seconds`; when true,
  it may decide only after the window. The window itself defaults to 15 seconds
  when `fallback_after_seconds` is omitted.
- The pending inbox includes requests for the approver's Subject, `SERVICE`
  requests owned by the approver's Subject (`Subject_Owner_UUID`), requests it
  is the primary route for, and two-person requests where it is a routed
  secondary approver. Postgres stores the routed set as JSONB
  (`0008_s5_two_person_fallback.sql`).
- Each accepted approval still emits its own `APPROVAL_GRANTED`/`APPROVAL_DENIED`
  event with the authenticated approver Subject, device, method and reason, so
  both signatures are independently auditable.

### SERVICE owner and policy-approved cross-Subject primary routing (T20)

- The primary routing target (`Approver_Device_UUID`) is normally a device of
  the request Subject. For a `SERVICE` request it may also be a device of the
  service's `Subject_Owner_UUID`; this owner route is the default and does not
  require `allow_cross_subject`.
- `approver_routing.allow_cross_subject` (default `false`) is a policy-controlled
  cross-subject switch. When `true`, it widens routing; a primary device that belongs to a different Subject is
  accepted only when policy resolved it through `approver_routing.rules[]` or
  `designated_device_uuid`. A device supplied directly in the request body
  (`Approver_Device_UUID`, reason `APPROVER_EXPLICIT`) is never policy
  authorization; it is rejected with `403 FORBIDDEN` (data-dictionary §10 rule
  18b, not `DEVICE_MISMATCH`).
- The same rule is applied by create, the pending inbox and the decision
  endpoint (`approvalRoutingDenial` / `canApproveRequest`), so a successful
  create cannot turn into a `403` on list or decide. The create-time snapshot
  is one typed `PrimaryApproverRoute` value (route kind plus the policy-controlled
  cross-subject switch), persisted as `allow_cross_subject_approver` +
  `approver_routing_reason` in `0009_s5_approver_owner_routing.sql`; rows
  created before the key existed keep `false`. The persisted reason string
  (`APPROVER_RULE[:name]`, `APPROVER_DESIGNATED`, …) is unchanged and parsed
  once at the storage boundary.
- After the fallback window the primary decision also opens to a device of the
  service's `Subject_Owner_UUID`, so an offline service device does not block
  the owner. This owner fallback applies to the first/primary decision only and
  is never added to `ApproverDeviceUUIDs`; the second approver still requires a
  policy-routed device.
- Rule 18a is unchanged: every approval's device must still belong to that
  approval's authenticated Subject. `allow_cross_subject` only affects the
  primary routing target and never gates the second approver (rule 20 / T12).
- Create rejections are persisted as `DENIED` with `APPROVER_ROUTING_DENIED`
  plus the resolution reason for audit. Allowed owner/cross-Subject routes add
  `APPROVER_OWNER_ROUTE` / `APPROVER_CROSS_SUBJECT_ALLOWED` to
  `Policy_Reasons`.
- Decision routing/eligibility rejections (`POST /v1/approvals/{id}/decision`)
  do not create or mutate a request. They return `403 FORBIDDEN`, keep the
  request `PENDING`, write no `APPROVAL_DENIED` event and create no approval
  row. Each decide-time attempt writes exactly one `APPROVAL_ROUTING_DENIED`
  audit event carrying the authenticated `Approver_UUID`,
  `Approver_Account`, `Approver_Device_UUID`, `Approval_Method`, the server
  `AttemptedAt` and the stable machine code
  `Routing_Denial_Reason=APPROVER_ROUTING_DENIED`. The human-readable detail
  stays in the structured `Warn` log. If the outbox write fails, the endpoint
  still returns `403` and logs the recorder error; the request is unchanged.
- Single-request approval detail (`GET /v1/approvals/{id}`) keeps the
  log-only denial: it returns `403 FORBIDDEN` and emits one structured `Warn`
  record with `request_id`, the authenticated `approver_subject_uuid` /
  `approver_device_uuid`, the stable `reason_code`
  (`APPROVER_ROUTING_DENIED`) and the human-readable `reason`, without writing
  an audit event.
- The bulk pending endpoint (`GET /v1/approvals/pending`) does not reject, log
  or emit events: it silently filters out requests the caller cannot approve,
  so listing cannot grow the audit hash chain row by row or become a request
  enumeration oracle.
- **T20 AC8 is closed by T29.** Decide-time routing/eligibility denials now
  reach the audit outbox as `APPROVAL_ROUTING_DENIED` (contract v1.2.0), while
  listing stays silent and single detail stays log-only. Contract work:
  https://github.com/wuyuzaddd/ssh-ca-center/issues/33 (T28); CA implementation:
  https://github.com/wuyuzaddd/ssh-ca-center/issues/34 (T29).

### Audit outbox projection (S7 boundary)

`audit_events.payload` is the internal outbox shape: it keeps operational
fields such as `Status`, `Revision`, approval-trust evidence and grant metadata
that the frozen `audit-event.schema.json` does not allow. The S7
WORM/SIEM forwarder must call `audit.ProjectEvent(event)` for every row instead
of exporting `payload` verbatim. The projection merges the envelope
(`SchemaVersion`, `EventID`, `RequestID`, `EventType`, `EventTime`,
`RecordedAt`) from the outbox row and keeps only the schema's versioned
property allowlist; a drift test pins the current list
(`audit.ContractPayloadKeys()`) to the contract. Projection versions are frozen
for hash reproducibility: `1` is the v1.3.0 allowlist, `2` is the v1.4.0
allowlist (six approval/LocalGrant fields, no v1.5.0 activation fields), and
`3` (current) adds the nine v1.5.0 BreakGlass activation fields. Migration
`0017_s12_audit_projection_v3.sql` widens the `projection_version` check to
`IN (1,2,3)`; new rows persist `3`, historical rows keep their original version
and record hash, and unknown versions fail closed. The stored outbox format,
state machine and emission timing are unchanged.

### Audit hash chain (S7)

Migration `0011_s7_audit_chain.sql` gives every `audit_events` row a unique,
NOT NULL `chain_seq` (legacy rows are numbered by `recorded_at,event_id`) and
adds the single-row `audit_chain` head seeded with 64 zeros. `AppendAudit`
locks that head row, so concurrent transactions in both Postgres and the
in-memory store extend one chain instead of forking it. The stored record hash
is:

```text
record_hash = lowercase_hex(SHA256(JCS(projected_event + {"Prev_Record_Hash": prev})))
```

`Record_Hash` is removed from its own preimage. `payload` is never rewritten;
`chain_seq`, `prev_record_hash` and `record_hash` are columns. On startup
`postgres.BackfillAuditChain` fills hashes for pre-S7 rows in final `chain_seq`
order, verifies already-hashed rows, and fails closed if the chain is not
contiguous or the stored head shows a deleted tail.

Migration `0026_s13_audit_storage_compaction.sql` (T163) stores new event
payloads, audit-batch canonical bytes and idempotency responses in compact
`bytea` columns with an encoding marker (raw DEFLATE or raw bytes) while the
legacy JSONB/bytea columns stay readable; `postgres.BackfillAuditStorage`
idempotently compacts pre-0026 rows after migrations. The repository decodes
both encodings, so `AuditEvent`/projection/record hashes, exports, offline
verification, idempotency replay/conflict/status semantics and mixed-version
legacy rows are unchanged. On a pre-0026 schema, reads/claim/mark/purge/export
(CA and device batches) and idempotency reads use legacy fallbacks while writes
return the explicit `ErrAuditStorageMigrationRequired` ("run Migrate") error.
`ca-admin storage-legacy` uses a conversion-only plain pool (no background
linker; dry-run is side-effect free, unlinked rows are refused) and reverses the
data representation for the upgrade-rollback smoke fixture (normal rollback
remains backup/restore). Export publication/failure/retry bookkeeping now lives in
`audit_export_ranges` (one range per device batch or contiguous CA/legacy run)
so export updates one range row instead of every `audit_events` row; legacy
per-row outbox columns remain as a fallback for pre-0026/mixed rows and are
copied back on conversion. The unused `audit_events_batch_idx` was dropped;
`event_id` primary key, partial chain-sequence uniqueness and the unlinked
index remain.

T166 (`wuyuzaddd/ssh-ca-center#186`, S13-fix-10) diagnosed the S0
`stage0-5k` latency regression after T160 and applied bounded fixes without
changing the wire/API/Schema, export/hash/idempotency semantics, durability or
contract-v1.5.2 thresholds/profiles (then-current baseline): compact encoding uses `flate.BestSpeed`
(still raw DEFLATE encoding 1), bounded channel pools for writers/readers
instead of GC-cleared `sync.Pool` churn, single-slice output and deterministic
parallel batch payload compression; the load harness opens its DB handle
without starting a background audit linker or queueing hints
(`OpenWithoutBackgroundLinker` / `OpenHarnessStore`; its chain waits/exports
only poll while the CA service linker/periodic sweep links rows); the deferred
linker trims incomplete `append_seq` groups so a device batch links
contiguously, coalesces at 250 ms, fetches notified committed rows by PK in
whole transaction groups, and returns post-update export columns in the same
UPDATE. Hinted rows are sorted by `(append_seq, append_pos, event_id)` and
checked in-transaction against the partial unlinked index for any older or
interleaved visible pending row; conflicts or link errors requeue whole hint
groups and force the full ordered fetch/drain, and startup/plain
notifications/periodic sweep also force full ordered fetch, so continuous
hints cannot starve or reorder older visible rows. Legacy range materialization
forces the partial index-only plan and restores the caller setting; the linker
uses `audit.PrepareEventPreferred` (existing canonical fast parser, generic
fallback; backfill still uses `PrepareEvent`) and new rows insert
`export_tracked=true`. Commits `b7f575d`, `85fa8bb`, `fd6f478`, `553fc6a`.
Isolated `/data` S0 PASS evidence on `553fc6a`:
`/data/sshca-loadtest/evidence/t166-review-final-stage0-5k-20261220T060314Z`
(`report.json` SHA-256
`f2ccf08c6f545869793d6d3c7f87e1c2c43327581f8072f1f5f8e8a4fc45e251`;
interactive p95/p99 105.83/205.05 ms, audit p95/p99 497.70/661.17 ms, warmup
and measurement 0 failed, export verified, cleanup PASS).
`scripts/upgrade-rollback-smoke.sh` waits up to 30 s after each schema-0026
pre/post certificate request for `audit_events.chain_seq = 0` rows to drain
before snapshotting/exporting the chain head (local smoke PASS log SHA-256
`207449553dc52e9c2a8e8a3619f56d3ffe855e2f93aebda4790ba1587060209a`); the
250 ms coalescing window is kept because lowering it multiplies link commits/
fsync/lock cycles without shortening the async HTTP 202 path. T171
(`wuyuzaddd/ssh-ca-center#191`) executes `FindExistingAuditEvents` per call
with `pgx.QueryExecModeDescribeExec` after confirming the cached named
statement's stale empty/small-table generic `Seq Scan on audit_events` plan
caused the T164 R2/R3 audit timeouts (T171 monitor PID472/PID496; local 300k
row repro 1,589.5 ms vs index scan); dedup SQL/classification/error semantics
are unchanged. T164 `wuyuzaddd/ssh-ca-center#184` ran the official
S0→S1→S2 staged acceptance and PASSED on 2026-12-27 on merged `c4d574e` /
`contract-v1.5.3` (see docs/performance-testing.md); pre-fix `auto_explain`
evidence is recorded in T171 docs
(`t171-ae-aborted-stage2-50k-20261227T055404Z`) and exposed additional stale
plans tracked by T172 `wuyuzaddd/ssh-ca-center#192` (fixed locally by setting
`plan_cache_mode=force_custom_plan` on all `openStore` pooled sessions,
preserving pgx named statement cache and T171 `DescribeExec`; no SQL/schema/
API/threshold/durability changes, `cmd/ca-admin` out of scope); mandatory
fixed-code VM 3-round diagnostic plus targeted `FindExistingAuditEvents`/
pending-link/idempotency plan capture PASSED (non-official
`t172-vmdiag-stage2-50k-20261227T071654Z`, report SHA `9bf09b2d...`, 3/3
rounds, zero timeout/loss, all budgets PASS, targeted plans Index Only
Scan/Index Scan generic=0); T172 merged PR
https://github.com/wuyuzaddd/ssh-cert-authority/pull/21 at
`c4d574ef35032c70848f4f704534f277854a0210`; **T164 official S0→S1→S2 staged
acceptance PASSED on 2026-12-27 on `c4d574e` / `contract-v1.5.3`** (S2 3/3
rounds, 1.8M audit events accepted/exported per round, zero timeout/loss,
host evidence `/data/sshca-loadtest/evidence/t164-official-*-20261227T080211Z/`;
see docs/performance-testing.md). S3 100k not run pending explicit user
confirmation; S4 non-blocking; manual gates not executed; no S3/S4 acceptance
is claimed.

T66 makes the signed payload the authority for UUID envelope text. **T68 release
note:** audit rows or WORM files written before T66 that carried uppercase
signed UUIDs may have hashed the lowercase `uuid`-column spelling; their record
hashes cannot be re-derived from the stored payload and do not verify under the
current projection. Rebuild such data from the source system or review it
manually before export; there is no automatic repair. The integration branch
carries no production legacy data, so no in-place migration is provided.

`audit.VerifyChainHead` currently has no production caller: the startup
backfill verifies its own hashes and the offline verifier checks export files.
Wiring a chain-head comparison into startup, export or purge needs an
independently persisted expected head and is deferred to S8.

Migration `0013_s7_audit_chain_anchor.sql` adds `audit_chain.start_seq` and
`start_hash`: the earliest surviving `chain_seq` and the predecessor hash it
links to. New databases default to `1` / 64 zeros; an existing database derives
the anchor from `min(chain_seq)` and that row's `prev_record_hash`, or from
`last_seq+1` / `last_hash` when the hot table is empty. Backfill verification
and the verifiers start at this anchor, so a chain whose oldest rows were
purged still verifies. `PurgePublishedAuditEvents` deletes only the contiguous
`PUBLISHED` prefix (a `PENDING`/`FAILED` row or a `chain_seq` gap stops it),
locks `audit_chain` so it cannot race a link/anchor update, waits for any
unlinked outbox rows first, advances the anchor to the first survivor, and never
resets `last_seq`/`last_hash`.

**T162 audit-chain linker decoupling (`wuyuzaddd/ssh-ca-center#182`).** State-
changing transactions and `POST /v1/audit/events` batches insert their durable
`audit_events` outbox rows (`chain_seq=0`) in the business transaction and
return without synchronously waiting for chain assignment; the same commit
keeps `synchronous_commit=on`, `fsync=on` and `full_page_writes=on` (no
durability weakening). A background single-writer `auditChainLinker` starts
with `Store`, drains pending rows on startup, is woken without blocking after
each commit, and also runs a one-second safety sweep to recover committed rows
whose notification was missed or ambiguous. Failed link attempts use bounded
exponential backoff; notifications during backoff do not bypass or shorten the
retry timer (the buffered wakeup is consumed after recovery). It batches up to
1000 rows in deterministic
`(append_seq, append_pos, event_id)` order, prepares/validates projections and
computes record hashes before taking the `audit_chain` head lock, then verifies
the head is unchanged and applies the row/head UPDATE in one short transaction;
optimistic head races and transient DB errors retry with bounded backoff.
`AppendAuditBatch` allocates one `append_seq` for the whole signed batch and
orders its rows with `append_pos`, so concurrent single events cannot interleave
inside a batch and the wire order is preserved without holding the
`audit_chain` lock across JSONB/COPY/index work. `WithTx` only wakes the linker
after commit: a request context cancellation or linker failure after commit
never turns a committed transaction into a false failure and never drops the
pending link. Export (`worm.Exporter.ExportPending`, through
`Store.WaitForAuditChainLinked`) and `PurgePublishedAuditEvents` wait/retry for
unlinked rows observed at entry before opening their claim/purge transaction,
notifying the linker once and honoring context cancellation/fail-closed
context/storage semantics. Wait polls use short pool queries that release the
connection between sleeps, so `SSHCA_DATABASE_MAX_CONNS=1` cannot deadlock the
background linker; a caller-owned transaction with unlinked rows fails closed
instead of waiting on a pinned connection. Pre-0019 schemas without
`append_seq` report nothing to wait for (no deferred outbox representation).
An incomplete chain is never presented as complete. Startup
`BackfillAuditChain`/`Migrate` and the linker startup pass deterministically
link any `chain_seq=0` rows left by a crash or failed/canceled linker using the
same `append_seq, append_pos, event_id` order and unchanged hash preimages,
anchors and heads. This needs no new schema migration: migration `0019`
already provides `append_seq`, `append_pos` and the partial unlinked index
(migration `0025` remains reserved and is not created in this branch;
current latest is T163's `0026`, so future migrations sort after `0026`). No wire,
export-format, error or hash semantics changed.

`cmd/ca-audit-verify -input export.jsonl -device-public-key device.pub.pem`
verifies the S7 JSONL export offline. Two formats are accepted.

For an export containing batches from several devices, use
`-device-key-dir` instead of a single key. The directory maps device UUIDs to
one or more PEM public keys, so rotated keys can remain verifiable:
`<device-uuid>.pem`, `<device-uuid>-<label>.pem`, or a `<device-uuid>/`
subdirectory with one file per key. The verifier looks the key up by
`signature.key_id` (the device UUID, never a fingerprint) and reports a missing
or non-matching device key explicitly. `cmd/ca-audit-export -action verify`
accepts the same flag for a whole WORM export directory.

The T61 per-batch file (the format the exporter writes) starts with a header
line that carries the batch metadata once and the file's chain anchor:

```json
{"format_version":1,"record_type":"batch_header","source":"DEVICE",
 "batch_id":"...","device_uuid":"...","batch_hash":"ab12...",
 "canonical_bytes":"<base64 RFC 8785 bytes>",
 "signature":{"algorithm":"ED25519","key_id":"...",
              "signature":"<base64>","batch_hash":"ab12..."},
 "received_at":"2026-12-12T12:00:00Z",
 "start_seq":1,"end_seq":500,"prev_record_hash":"0000...",
 "head_hash":"cd34...","event_count":500}
```

Every following line is one event and never repeats the batch payload:

```json
{"record_type":"event","event":{...projected contract event...},
 "chain_seq":1,"prev_record_hash":"0000...","record_hash":"ab12...",
 "batch_id":"..."}
```

CA-originated events (`batch_id IS NULL`) have no batch provenance, so they are
written to their own file with `"record_type":"anchor_header","source":"CA"` and
no signature. The header's `start_seq`/`prev_record_hash` anchor is not trusted
as a starting point: by default verification starts only from the implicit
`{1, genesis}` anchor and rejects a non-genesis file. A stream whose prefix was
purged must be verified with explicit `-start-seq`/`-start-hash` taken from the
independently persisted `audit_chain` anchor, and the header's `start_seq`/
`prev_record_hash` must match that supplied anchor. Verification then checks
sequence contiguity, every predecessor link and record hash, `event_count`, the
header `head_hash`, each record's `batch_id` membership, and (with a device key)
the canonical bytes, `batch_hash` and detached Ed25519/ECDSA-P256 batch
signature. For a device batch it also parses
the signed canonical events and proves each one appears exactly once in the file
with the same normalized content (chain fields removed, database timestamps at
microsecond precision); a valid signature attached to an unrelated event, a
missing event, a duplicate or an extra event is rejected. A legacy
single-record T57/T58 envelope stream is still accepted only when it is
chain-only. A legacy envelope that carries a `batch` object is rejected as
unverifiable (`LEGACY_BATCH`) even with a valid detached signature and device
key: the legacy format repeats the signed payload on every line and has no
file-level anchor or event count, so it cannot prove that the stream contains
exactly the signed events. Re-export such a batch in the T61
`format_version=1` format, which verifies full membership. For the chain-only
legacy format `-start-seq`/`-start-hash` supply the persisted purge anchor.
`-expect-head-seq` and
`-expect-head-hash` compare the export tail with an independently stored
`audit_chain` head, which is what detects deletion of the last record. The first
break is reported and the process exits non-zero.

### Audit batch ingestion and WORM export (S7/T58/T61/T63/T64/T68)

`POST /v1/audit/events` requires a device token plus mTLS, an
`Idempotency-Key`, and a batch of 1-500 contract `AuditEvent` objects. The
server recomputes the RFC 8785 canonical payload
`{batch_id,device_uuid,sent_at,events}` (events in wire order, every timestamp
normalized to UTC `RFC3339Nano`, including the nested
`events[].Attestation.signed_at`; `signature.signed_at` is outside the payload
and does not affect `batch_hash`) and verifies `signature.batch_hash` and the
detached signature with the authenticated device's
`devices.signing_public_key_pem`. `signature.key_id` must equal that device
UUID and `batch.device_uuid` must match the authenticated token/mTLS identity.

Every event is validated against the full frozen `audit-event.schema.json`
before anything is written: unknown properties, missing required fields,
wrong types, enum/const violations, UUID version/variant, hostname and IP
formats, pattern fields (`Routing_Denial_Reason`, `Certificate_Serial`,
`PublicKey_Fingerprint_SHA256`, `TransportHop_Session_ID`, chain hashes),
booleans, `Attestation`, `Principals` (1-16 unique SSH accounts, never a
device UUID), `Policy_Reasons` and TTL bounds, timestamp formats and the
conditional `allOf`/`not` clauses (SERVICE owner, transport hop fields,
`UNAVAILABLE` app context, per-event-type required fields and the v1.5.0
`BREAK_GLASS_ACTIVATION` activation rules: required BreakGlass fields,
`Certificate_Purpose=BREAK_GLASS_CACHE`, `Request_Origin=BREAK_GLASS`,
`Activation_Mode=OFFLINE`, forbidden `Certificate_Serial`, fields/origin
forbidden on non-activation events, `SUCCEEDED`/`FAILED` rules and
`Reauth_Method` excluding `LOCAL_GRANT`). Activation `EventTime`/`RecordedAt`
and the batch `sent_at` of a batch carrying an activation event follow the
contract `Timestamp`/T59 rule: legal RFC 3339 wire inputs (including numeric
timezone offsets such as `+05:00` and up to 9 fractional digits) are accepted
and normalized to canonical UTC `RFC3339Nano` in the signed canonical bytes;
strict UTC `RFC3339Nano` is the canonical output/comparison form, not a
requirement to reject valid offset wire input. Malformed or missing timestamps
and non-nanosecond fractional precision remain whole-batch `400
VALIDATION_FAILED`; timing order is compared on parsed instants, so offsets
are equivalent. The rules mirror the frozen schema;
`TestAuditEventSchemaMirrorMatchesContract` and the v1.5.0 activation example
parity test in `internal/api` fail when the mirror drifts. Schema/parse failures
are `400` and write neither events nor an `audit_batches` row; an over-500 batch
or oversized body is `413`; signature, identity and semantic failures are
`422`.
A `batch_id` that is already stored with the same canonical bytes is a replay:
the stored receipt is returned with `202` and nothing is written. Canonical
bytes, not the raw body, are compared, so a retry that only changes timestamp
offsets (for example `+08:00` versus `Z`) or JSON property order is still a
replay. Reusing a `batch_id` with different canonical bytes is `422
IDEMPOTENCY_CONFLICT` (the endpoint documents no `409`).

Audit identities are UUID values, not text. Postgres already compares the
`uuid` columns by value; T68 makes the batch advisory lock, memory-store
batch/event/tombstone lookups and in-batch event deduplication use
`audit.UUIDValueKey`/`audit.SameUUIDValue` as well. An uppercase and a lowercase
spelling of one `batch_id` or `event_id` therefore serialize on one lock and
resolve to one stored record instead of racing to a database constraint error.

Migration `0012_s7_audit_ingest.sql` adds `audit_batches` (canonical bytes,
signature and stored receipt) plus `audit_events.batch_id/source/worm_attempts/
next_attempt_at/last_error`. Accepted events are inserted as durable outbox rows in the same transaction
and linked into the hash chain in wire order by the background single-writer
linker described above (with export/purge waiting for unlinked rows rather than
exposing a partial chain). Every `event_id` is unique across the audit
stream: a repeated `event_id` inside one batch, or one already stored in a hot
audit row or an `audit_event_tombstones` row under any batch, rejects the whole
batch with `422 IDEMPOTENCY_CONFLICT`. The service classifies every event before
inserting the batch receipt, and writes the receipt plus all events in one
transaction, so a rejected batch leaves no `audit_batches` row and no event
behind. The contract receipt keeps its `duplicates` and `rejected` fields, but
T64 no longer accepts cross-batch event duplicates: a fresh receipt reports
`duplicates: 0`, while a replayed batch returns its original stored receipt.
A legacy accepted-only export file written before T64 does not satisfy batch
membership and is reported as unverifiable (quarantined); it is not repaired.

T135 adds per-event timing validation for `BREAK_GLASS_ACTIVATION` events
without changing the receipt codes or adding per-event signatures. After
device authentication, batch signature/hash verification, batch-idempotency
replay and the whole-batch event_id duplicate/conflict classification, each
activation event must satisfy `EventTime <= RecordedAt <= batch.sent_at`
(historical `EventTime` is allowed). A violation rejects only that event:
`receipt.rejected[]` carries `{event_id, code: "VALIDATION_FAILED", message}`
with the offending `EventTime`/`RecordedAt`/`sent_at` field name(s), the event
is excluded from `accepted`, `audit_events`, the hash chain and the WORM
outbox, while the rest of the batch is still accepted, stored and
hash-chained. An all-rejected batch still returns `202` and stores its receipt
and `audit_batches` idempotency row. Replays return the same stored receipt without
writing again. Duplicate or already-stored event ids keep their existing
whole-batch `422 IDEMPOTENCY_CONFLICT` precedence. Successful and failed
activation events project and export all v1.5.0 activation fields intact. For a
mixed batch (accepted plus timing-rejected events), the accepted rows form the
chain/export records while the signed batch header records exactly those
rejected signed event IDs in `rejected_event_ids`. Before writing a header the
exporter validates the stored receipt: `accepted` equals the claimed event
count, every rejected entry has `code=VALIDATION_FAILED`, IDs are unique,
present in the signed canonical batch, correspond to a
`BREAK_GLASS_ACTIVATION` event that actually violates
`EventTime <= RecordedAt <= sent_at` against the signed `sent_at`, are disjoint
from exported records, and exported identities plus rejected members partition
the full signed batch exactly. The offline verifier independently recomputes
the same invariants from the signed canonical bytes instead of trusting the
header: unknown, duplicate, non-activation, valid-event, overlapping or
count/partition tampering (for example reclassifying a legal
`CERTIFICATE_ISSUED` or valid activation as rejected) fails closed. Thus the
batch still exports as one immutable file without weakening membership checks.

Migration `0014_s7_audit_tombstones.sql` adds `audit_event_tombstones`
(`event_id`, `batch_id`, `content_hash`, `device_uuid`, `purged_at`). Purging a
`PUBLISHED` hot row writes its tombstone in the same transaction, before the
delete: `content_hash` is the SHA-256 of the canonical payload without the
server-owned chain fields, which is the same identity ingest deduplication uses.
A device that retries an upload after the hot window resolves to a conflict,
never to a second chain record. Once the `audit_batches` row is deleted the
canonical bytes are no longer available to compare, so even the original batch
is a conflict rather than a replay after a purge. An `audit_batches` row is
deleted only once no hot event references it and its tombstone is written; the
immutable WORM file keeps the canonical bytes.

The worker (`cmd/ca-audit-export`, or ca-service when
`SSHCA_AUDIT_EXPORT_DIR` is set) claims **one export unit per transaction**: one
complete device batch, or a contiguous run of CA-originated events bounded by
`SSHCA_AUDIT_EXPORT_LIMIT`. A batch is never split by that limit. Claims are
serialized with the `audit_export` advisory lock so two workers cannot interleave
inside one chain range. A claim is all-or-nothing: when any stored row of the
batch is already `PUBLISHED`, still waiting for a retry, or the batch is not
contiguous in the chain (a gap, including at the first or last row), the claim
carries a `Problem`, the due rows stay retryable and no file is written; the due
tail of a batch is never exported alone. Before the header is written it is
checked against the signed canonical payload: `event_count`, the claimed event
count and the signed canonical event count must all be equal, otherwise the
unit fails with no file. Each unit is streamed to a deterministic file name
(`audit-v1-batch-<batch_id>.jsonl` or `audit-v1-ca-<start_seq>.jsonl`), fsynced,
linked into place without overwriting (`O_EXCL`, or adopted when the retry
produces byte-identical content), and given a detached SHA-256 sidecar.
`manifest.jsonl` records the cross-file order. The exporter and file purge take
the same `.audit-export.lock` `flock` around every manifest load-modify-save, so
a concurrent purge or a second exporter can never drop an entry (a lost
update); the Postgres advisory lock does not cover the pure filesystem helper.
Success marks that unit's
range `PUBLISHED`; a failed write marks it `FAILED` with an incremented attempt
count, `last_error` and `next_attempt_at`, so a later run retries it without
duplicating a chain sequence (no per-event `audit_events` UPDATE on the T163
path; logical state is derived from the range ledger and legacy rows remain
compatible). `-action purge` removes published hot rows after
the one-year hot window and JSONL files after the seven-year WORM window.
**Known pre-existing gap (not fixed by T153):** `internal/worm.PurgeFiles`
deletes any `*.jsonl` file in the export directory whose mtime is older than
the cutoff (except `manifest.jsonl`) without verifying that the deleted files
form a contiguous published chain prefix in manifest order. A prefix-order- and
anchor-aware purge is required before relying on file purge alone to preserve a
verifiable WORM tail; see `TODO.md`. `-worm-retention 0` (or any non-positive
value) disables WORM file purge,
matching ca-service's `AuditWORMRetention > 0` guard: the command prints an
explicit disabled message, still applies hot-row retention, and deletes no WORM
files. `-action verify` rechecks sidecars, headers, the cross-file chain and
batch signatures offline. The per-line scanner limit is above 4/3 of
`MaxAuditBatchBytes`, so a maximum-size batch header reads back.

T153 adds the S13 end-to-end audit export/verification evidence and hardens the
offline verifier against the normative T146 rules without changing any wire
API, field, event type or receipt code:
- `TestIntegrationT153AuditChainWORMExportAndOfflineVerifyE2E` drives the real
  HTTPS/mTLS CA handler over Postgres: a CA-originated `REQUEST_RECEIVED`
  event, two device-signed batches (multi-device, RFC3339 offset
  canonicalization, BreakGlass activation `SUCCEEDED`/`FAILED` plus two
  timing-invalid activations rejected per event), exact replay idempotency,
  same-`batch_id` and cross-batch `event_id` conflicts, deterministic export
  (`ca-audit-export`), independent structural/hash-chain checks, device key
  directory verification, tamper matrix (`record`/`event` chain fields,
  header metadata, signature, `rejected_event_ids`, member order/omission,
  manifest/sidecar noise and missing keys), WORM purge anchor/head and
  hot-row purge anchor/head verification.
- The offline verifier now fails closed on non-canonical/duplicate JSON keys,
  trailing data or unknown header/record/signature/manifest fields, with
  per-record-type header allowlists (`anchor_header` accepts only anchor fields
  and rejects batch/provenance fields such as `device_uuid`, `batch_hash`,
  `received_at` and `rejected_event_ids`; `batch_header` retains its declared
  fields); validates exported events against the frozen AuditEvent schema and
  normalized UTC microsecond `EventTime`/`RecordedAt`; requires batch-header
  `received_at` and `signature.signed_at` to be canonical normalized UTC
  RFC3339Nano (offset and non-canonical fractional precision rejected); requires
  exported event `Prev_Record_Hash`/`Record_Hash` to equal the record chain
  columns; validates the exact `{batch_id, device_uuid, sent_at, events}`
  canonical root shape, signed canonical batch event schema/timestamps, and
  requires accepted batch members to preserve signed wire order after filtering
  rejected events; rejects unsorted/duplicate/unknown manifest entries,
  unsafe manifest `file_name` values (must be a plain `audit-v1-*.jsonl`
  basename) and manifest/files mismatch; and rejects sidecars that are not
  lowercase 64-hex. `ca-audit-verify` and single-file verification require the
  implicit `{1, genesis}` anchor when `-start-seq`/`-start-hash` are omitted;
  any non-genesis T61 file requires the explicit persisted anchor, so an
  attacker re-anchoring the unauthenticated header fails.
- Existing T121/T135 Postgres projection compatibility tests remain green:
  historical v1.3 `projection_version=1` and v1.4 `projection_version=2` rows
  keep their original allowlists and frozen `record_hash` values through
  upgrade, while new rows persist v1.5 `projection_version=3` and mixed-version
  chains export and verify offline.
- `scripts/audit-export-e2e.sh` runs the same T153 flow against the T148
  compose stack (real CA, Postgres, mock OpenBao/IdP, Target sshd) using
  `ca-admin` enrollment, real mTLS upload, `ca-audit-export` export to a 0700
  local temporary directory, independent host-side Python structural/hash-chain
  checks (manifest ordering and SHA-256 sidecars, headers/anchor/head,
  canonical bytes and batch_hash/signature metadata fields, record-hash
  recomputation, accepted event ID order/exclusion and activation projection),
  and both offline verifier commands (which recompute device signatures, batch
  membership and `rejected_event_ids` legality) with explicit anchors for
  non-genesis files, an independent expected-chain-head check and fail-closed
  tamper failures. The temporary directory (keys, tokens, audit JSONL/sidecars)
  is removed on exit and only local temp directories are used for
  Postgres/export data; operators may copy reports/exports to the NAS evidence
  share, never Postgres data/WAL or credentials.
- Performance baseline/deviation note (contract `docs/performance-baseline.md`
  §5 and review checklist): T153 changes the offline audit
  export/verification parse path, not the online request/issuance hot path. The
  exporter now also validates every signed canonical event against the frozen
  AuditEvent schema and timestamp canonicalization before writing, and the
  offline verifier performs strict JSON decoding, per-record-type header
  allowlists, event-schema validation and timestamp checks per record line. The
  work remains linear in export bytes under the unchanged line cap
  `MaxExportLineBytes = 4/3 * MaxAuditBatchBytes + 256 KiB`. The large-batch
  proportionality test bound is `4/3*len(canonical) + len(canonical) + 2 MiB`
  (widened from `4/3*len(canonical) + 2 MiB`) because the legal large-batch
  fixture now carries padding inside schema-valid projected events: the
  canonical bytes appear once base64-encoded in the header and each event line
  carries its own projected event, never a per-event copy of the whole
  canonical batch. A full/CI-scale load profile was not rerun for this
  offline-only T153 change; this is a recorded deviation from the §5 rerun
  expectation, with the targeted T153/export tests and large-batch
  proportionality test as local evidence, and the release baseline remains
  required before release.

## Run

```bash
export SSHCA_DATABASE_URL='postgres://user:pass@127.0.0.1:5432/sshca?sslmode=disable'
export SSHCA_POLICY_FILE='./policy.yaml'
export SSHCA_SIGNER_BACKEND='file'
export SSHCA_SIGNER_FILE='./ca_ed25519'
export SSHCA_SIGNER_DEV_MODE='true'
go run ./cmd/ca-migrate
go run ./cmd/ca-service
```

`SSHCA_POLICY_FILE` and a valid S4 signer configuration are required; the
service refuses to start without them. Environment variables:

| Variable | Default |
|---|---|
| `SSHCA_LISTEN_ADDR` | `127.0.0.1:8443` |
| `SSHCA_DATABASE_MAX_CONNS` | `64` (1–200; bounded Postgres connection pool) |
| `SSHCA_DEFAULT_TTL_SECONDS` | `300` |
| `SSHCA_MAX_TTL_SECONDS` | `3600` |
| `SSHCA_BREAK_GLASS_MAX_TTL_SECONDS` | `604800` |
| `SSHCA_APPROVAL_WINDOW_SECONDS` | `120` |
| `SSHCA_CLOCK_SKEW_SECONDS` | `30` |
| `SSHCA_EXPIRY_INTERVAL_SECONDS` | `15` |
| `SSHCA_IDEMPOTENCY_TTL_SECONDS` | `86400` |
| `SSHCA_REQUEST_RETENTION_SECONDS` | `86400` (EXPIRED request stays queryable, then 410) |
| `SSHCA_CLEANUP_INTERVAL_SECONDS` | `3600` (purge worker cadence) |
| `SSHCA_AUDIT_EXPORT_DIR` | empty: WORM export worker disabled |
| `SSHCA_AUDIT_HOT_RETENTION_SECONDS` | `31536000` (purged audit rows; one year) |
| `SSHCA_AUDIT_WORM_RETENTION_SECONDS` | `220752000` (immutable JSONL retention; seven years) |
| `SSHCA_AUDIT_EXPORT_INTERVAL_SECONDS` | `60` |
| `SSHCA_AUDIT_EXPORT_BACKOFF_SECONDS` | `30` (failed export retry delay) |
| `SSHCA_AUDIT_EXPORT_LIMIT` | `1000` (events per CA export file; a device batch is never split) |
| `SSHCA_TRUSTED_PROXY_CIDRS` | empty: never trust `X-Forwarded-For` |
| `SSHCA_VPN_EGRESS_CIDRS` | empty: no VPN egress classification |
| `SSHCA_DEVICE_CA_CERT_FILE` / `SSHCA_DEVICE_CA_KEY_FILE` | empty: ephemeral dev CA |
| `SSHCA_TLS_CERT_FILE` / `SSHCA_TLS_KEY_FILE` | empty: plain HTTP (dev only) |
| `SSHCA_TOKEN_HMAC_SECRET` | empty: ephemeral dev secret |
| `SSHCA_DEVICE_CERT_TTL_SECONDS` | `7776000` (90d) |
| `SSHCA_DEVICE_TOKEN_TTL_SECONDS` | `900` |
| `SSHCA_APPROVER_TOKEN_TTL_SECONDS` | `300` |
| `SSHCA_ENROLLMENT_TOKEN_TTL_SECONDS` | `86400` |
| `SSHCA_APPROVAL_IDLE_REVOKE_SECONDS` | `5184000` (60d) |
| `SSHCA_HEARTBEAT_IDLE_REVOKE_SECONDS` | `2592000` (30d) |
| `SSHCA_DEVICE_SWEEP_INTERVAL_SECONDS` | `3600` |
| `SSHCA_POLICY_FILE` | required: YAML policy file |
| `SSHCA_POLICY_ATTRIBUTE_URL` | empty: no IdP/CMDB HTTP adapter (empty static attributes) |
| `SSHCA_POLICY_ATTRIBUTE_TIMEOUT_SECONDS` | `2` |
| `SSHCA_POLICY_ATTRIBUTE_TOKEN` | empty: no `Authorization` header |
| `SSHCA_POLICY_OPA_URL` | empty: OPA guard disabled |
| `SSHCA_POLICY_OPA_TIMEOUT_SECONDS` | `2` |
| `SSHCA_POLICY_OPA_TOKEN` | empty: no `Authorization` header |
| `SSHCA_APPROVER_FALLBACK_SECONDS` | `15` (service default; per-request policy value overrides) |
| `SSHCA_APPROVER_FALLBACK_SECONDS` | `15` |
| `SSHCA_POLL_AFTER_SECONDS` | `2` |
| `SSHCA_SIGNER_BACKEND` | required: `file`, `ssh-agent`, `openbao-transit`, `gcp-kms` |
| `SSHCA_SIGNER_KEY_ID` | `ca-v1` |
| `SSHCA_SIGNER_DEV_MODE` | `false` (must be true for file/ssh-agent) |
| `SSHCA_SIGNER_FILE` / `SSHCA_SIGNER_AGENT_SOCKET` / `SSHCA_SIGNER_AGENT_KEY` | signer backend inputs |
| `SSHCA_OPENBAO_ADDRESS` / `SSHCA_OPENBAO_TOKEN` / `SSHCA_OPENBAO_MOUNT` / `SSHCA_OPENBAO_KEY_NAME` / `SSHCA_OPENBAO_NAMESPACE` | OpenBao Transit inputs |
| `SSHCA_GCP_KMS_KEY_NAME` | GCP KMS key resource |

`ca-service` does not override Go's garbage-collector setting: when `GOGC` is
unset the Go runtime default (`GOGC=100`) applies, and an operator can set
`GOGC` explicitly to tune the CPU/heap tradeoff (a higher value such as
`GOGC=400` reduces GC cycles but increases live heap/RSS headroom, which must
fit the container memory budget, for example the compose CA `mem_limit` of
256 MiB). The load harness `cmd/ca-loadtest` alone defaults to `GOGC=400`
when unset so its measurement is not dominated by GC; production `ca-service`
startups do not inherit that hidden override.

`/healthz` is liveness only: it returns `200 ok` while the process is running,
regardless of dependency state. `/readyz` is fail-closed readiness and requires
**both** a working Postgres connection (`store.Ping`) and a successful live
signer/KMS probe (`signer.ProbeSigning`: sign a fresh random challenge and
verify the signature against the current signer public key). If either check
fails, returns an error or is unconfigured (`nil`), `/readyz` returns `503`
with the contract `Problem` envelope `code=SERVICE_UNAVAILABLE` and a generic
detail; dependency errors, tokens, keys and internal configuration details are
never returned or logged by the probe. `/healthz` and `/readyz` are internal
operational endpoints and are intentionally absent from the client OpenAPI
contract. No `/metrics` listener is implemented in this ticket; if added it
must listen on an internal address only and must not be anonymously exposed.
S2 device, S5 certificate/approval, S6 trust/KRL, S7 audit ingestion/WORM and
S12 BreakGlass entitlement routes are implemented; unconfigured services
(including the S12 entitlement routes when no `BreakGlassOptions` service is
wired) return the contract `501` stub.

An `EXPIRED` request remains readable through `SSHCA_REQUEST_RETENTION_SECONDS`;
after the cleanup worker purges it, polling returns `410 REQUEST_EXPIRED`.
Unknown request ids remain `404 REQUEST_NOT_FOUND`. Only peers inside
`SSHCA_TRUSTED_PROXY_CIDRS` may supply the observed client address through
`X-Forwarded-For`; otherwise the transport remote address is authoritative. The
declared, observed and effective public IP are all retained in the audit event.

When TLS is configured, the server presents `SSHCA_TLS_*`, requests a client
certificate if one is supplied (`VerifyClientCertIfGiven`, so enrolment can use
its one-time token without mTLS) and rejects revoked device certificates during
the handshake. Revocation additionally requires a peer certificate. Production
must terminate TLS at a proxy only if that proxy forwards and verifies the
client certificate; see `TODO.md`.

## Compose integration environment (S13/T148)

The repository-root `compose.yaml` and `deploy/compose/` provide a
one-command Docker Compose development/acceptance stack with Postgres, the real `ca-service` process over HTTPS/TLS 1.3 and device
mTLS, a mock OpenBao Transit KMS, a mock IdP/CMDB attribute endpoint and a
Linux Target sshd trusting the CA public key. Runtime-only secrets and dev
certificates are generated at startup into separate least-privilege local
Docker volumes (CA keys/certs only in the CA container, each mock receives
only its own token, Postgres only its password); `ca.env` and `policy.yaml`
contain no secrets or private keys. The T147
`ca-admin enrollment-token issue` CLI bootstraps one-time tokens over the same
operator path, and `scripts/compose-smoke.sh` runs the zero-to-deploy smoke
(readiness, token issuance, enrollment, mTLS bundle/KRL, Target sshd trust)
with fail-fast diagnostics and full container/volume cleanup. Reusing a
`key_id` with different key material from stale/mixed volumes is rejected and
fails the smoke (the trust bundle and Target key mismatch) rather than
succeeding; reset all volumes with `down -v` and see
`deploy/compose/README.md` troubleshooting for conflict causes. Postgres data
and WAL stay in the local `postgres-data` Docker volume, never on NAS/SMB. The
mock components and generated dev credentials are explicitly development-only
and not production security boundaries. See `deploy/compose/README.md` for
start/config/cleanup/mock boundaries/troubleshooting and the minimal
upgrade/rollback path; production release upgrade/rollback documentation is
owned by S13/T155. T151 adds `scripts/trust-lifecycle-e2e.sh` and
`deploy/compose/policy-trust-lifecycle.yaml` for device-revocation cascade/race
(including real POST renewal/BreakGlass renewal workers), KRL ETag/304 +
`ssh-keygen -Q` + real Target sshd connection rejection with a mandatory
revoked-key log assertion, and the four-phase CA public-key rotation/rollback
drill through `ca-admin` and the HTTP bundle/KRL endpoints; Target sshd checks
`RevokedKeys` against a synced KRL and initializes a valid empty KRL before
first sync. The drill proves the production premature-contraction refusal
(`ErrCAKeyGraceActive`; explicit `--emergency` is covered by unit/CLI tests),
then ages only the local fixture `grace_period_ends_at` for deterministic
post-grace contraction. The mock OpenBao holds two development keys so the CA
is actually switched between signer keys via compose overrides: the configured
old DEPRECATED/REVOKED signer fails `/readyz` and issuance closed, and the new
ACTIVE signer signs a certificate verified by `ca_key_id` and OpenSSH
`Signing CA:` fingerprint; the guard serializes check+sign with the trust
advisory lock used by `ca-admin` deprecate/revoke. Target sshd revocation-log
evidence is asserted against the exact `Authentication key ... revoked by file
/etc/ssh/revoked_keys` phrase (whitespace-tolerant). Target trust
convergence/contraction is an operator check on bundle-derived artifacts (no
client bundle-watermark report API exists in the frozen contract); production
KMS/HSM automatic key swap remains an external operator follow-up (see
`TODO.md`). T151 itself does not claim the contract performance baseline is
met; final §5 staged S2 50k acceptance was delivered by T164 official staged
S0→S1→S2 PASS on 2026-12-27 on `c4d574e`/`contract-v1.5.3` (S2 3/3 rounds),
after T169 aligned harness environment/budgets to contract-v1.5.3 and
T171/T172 fixed stale query plans (mandatory fixed-code VM 3-round diagnostic
PASS recorded non-officially in
`t172-vmdiag-stage2-50k-20261227T071654Z` with targeted three-query plans;
T171 PR https://github.com/wuyuzaddd/ssh-cert-authority/pull/20 merged as
`bb887e0`; T172 PR https://github.com/wuyuzaddd/ssh-cert-authority/pull/21
merged as `c4d574e`; final `integration/s13` `687b19d` includes T164 docs PR
https://github.com/wuyuzaddd/ssh-cert-authority/pull/22). T156 final closeout
verification/handoff and CI/PR-merge disposition are recorded in local
`.scratch/s13-handoff.md` and
https://github.com/wuyuzaddd/ssh-ca-center/issues/175. S3 100k remains unrun
pending explicit user confirmation; S4 200k non-blocking; manual gates not
executed; do not claim S3/S4 capacity.

## Tests

```bash
go test ./...
go vet ./...

# S5 HTTP tests: create/poll/issue, ETag 304, long poll, concurrent decision,
# headless 403, revision conflict 409, two-person approval, policy-deny audit.
go test ./internal/api -run 'TestCreate|TestStatus|TestConcurrent|TestHeadless|TestRevision|TestLongPoll|TestTwoPerson|TestPolicyDeny' -v

# S6 trust tests: CA key invariants, bundle ETag/304, cumulative KRL and
# ssh-keygen parsing/revocation (skipped only when ssh-keygen is unavailable).
go test ./internal/domain -run Trust -v
go test ./internal/api -run 'Trust|CAPublicKeys|RevocationsKRL|KRLUpdate' -v

# S6 management CLI: dry-run no writes, private key rejection, last-ACTIVE
# rotation rejection, atomic bundle/KRL export and ssh-keygen -Q parsing.
go test ./internal/admin ./cmd/ca-admin -v

# S13/T147: enrollment-token bootstrap CLI, readiness probes and signer probe.
go test ./internal/signer ./internal/api ./internal/admin ./cmd/ca-admin -run 'ProbeSigning|Readyz|Healthz|EnrollmentToken' -v

# S13/T153: strict WORM/offline verifier hardening, projection compatibility
# and offline CLI anchor checks.
go test ./internal/audit ./internal/worm ./cmd/ca-audit-verify -run 'T153|T121|T135|T61|T62|T65' -v

# S13/T153: real CA HTTPS/mTLS + Postgres e2e export/offline verify/tamper test
# (also covered by the CI Integration suite with 0 skips).
SSHCA_TEST_DATABASE_URL='postgres://test:test@127.0.0.1:55432/sshca?sslmode=disable' \
  go test ./internal/store/postgres -run '^TestIntegrationT153' -count=1 -v

# S13/T153: compose stack audit hash-chain/WORM/offline verifier E2E
# (uses local temp directories; requires Docker and the pinned contract checkout).
SSHCA_CONTRACT_DIR=../sshCA-center scripts/audit-export-e2e.sh

# S13/T151: device revocation/issuance race, signer-key guard serialization
# (domain + real Postgres), and compose trust-lifecycle E2E (revocation,
# KRL/sshd, rotation/rollback).
go test ./internal/trustguard ./internal/domain -run 'Guard|T151' -count=1 -v
SSHCA_TEST_DATABASE_URL='postgres://test:test@127.0.0.1:55432/sshca?sslmode=disable' \
  go test -race ./internal/trustguard ./internal/domain ./internal/store/postgres -run 'T151|Guard' -count=3 -v
SSHCA_CONTRACT_DIR=../sshCA-center scripts/trust-lifecycle-e2e.sh

# S13/T161: shared issuance trust lock (migration 0024), concurrent issuance
# barrier over decision/LocalGrant/BreakGlass, exclusive mutation ordering and
# fail-closed errors on real Postgres.
SSHCA_TEST_DATABASE_URL='postgres://test:test@127.0.0.1:55432/sshca?sslmode=disable' \
  scripts/agent-test.sh -race -count=5 ./internal/trustguard ./internal/store/postgres ./internal/domain -run 'T161|T151|Guard|Trust'
SSHCA_TEST_DATABASE_URL='postgres://test:test@127.0.0.1:55432/sshca?sslmode=disable' \
  scripts/agent-test.sh ./...

# S13/T152: security negative/fail-closed suite, redaction and exposure checks.
go test ./internal/devicetoken ./internal/api ./internal/policy ./internal/signer ./cmd/ca-service ./deploy/compose -run 'T152' -v
SSHCA_TEST_DATABASE_URL='postgres://test:test@127.0.0.1:55432/sshca?sslmode=disable' \
  go test ./internal/store/postgres -run 'T152|Integration' -v
scripts/compose-smoke.sh

# Postgres integration tests (migrations, concurrent revision, duplicate
# approval, idempotency conflict, expiry outbox, request options, pending
# inbox, device enrolment/revocation, stale-approval sweep, trust bundle/KRL)
SSHCA_TEST_DATABASE_URL='postgres://test:test@127.0.0.1:55432/sshca?sslmode=disable' \
  go test ./internal/store/postgres -run Integration -v
```

CI (`policy-ci.yml`) starts a `postgres:16-alpine` service and exports
`SSHCA_TEST_DATABASE_URL`; a dedicated step fails if any `TestIntegration*` test
is skipped, so **0 skips applies to the Postgres integration suite**. The
OpenBao Transit live test is opt-in and still skips locally and in CI unless all
three variables are set:

```bash
SSHCA_TEST_OPENBAO_ADDR='https://openbao.example:8200' \
SSHCA_TEST_OPENBAO_TOKEN='...' \
SSHCA_TEST_OPENBAO_KEY='ca' \
  go test ./internal/signer -run TestOpenBaoTransitIntegration -v
```

`SSHCA_TEST_OPENBAO_KEY` maps to `Config.OpenBaoKeyName`; the live test signs
and verifies with an `ed25519` Transit key. ECDSA live coverage stays pending
while the Transit request shape is revisited (see `TODO.md`). The protocol-level
httptest coverage in `internal/signer/openbao_test.go` always runs.

## Policy provider (S3)

`internal/policy` exposes a pluggable `Provider` with three implementations:

| Implementation | Purpose |
|---|---|
| `YAMLProvider` | Built-in default policy: principal allowlist, target groups, TTL caps, required approvals, BreakGlass, single-device mode, approver routing |
| `OPAProvider` | Optional OPA/Rego HTTP decision endpoint; timeout, non-2xx, malformed or ambiguous results fail closed |
| `GuardedProvider` | Runs YAML as the base and OPA as a deny/tighten-only guard |
| `AttributeProvider` | Read-only IdP/CMDB attribute adapter (`HTTPAttributeProvider`, `StaticAttributeProvider`); it supplies group attributes and never returns ALLOW/DENY. OPA and HTTP attributes share helper settings and a 1 MiB response limit; each may construct its own `http.Client` when none is injected |

Evaluation never signs a certificate. The S5 API layer applies the returned
`TTLCap`, `RequiredApprovals`, `AutoSignAllowed`, `ApproverDeviceUUID`,
`PrimaryApproverRoute` (typed route + `allow_cross_subject` snapshot),
`ApproverDeviceUUIDs`, `ApproverFallback`, `ApproverFallbackEnabled` and
`SingleDeviceMode`. `BreakGlassAllowed` is returned as a policy-output field;
the built-in provider denies with `BREAK_GLASS_NOT_ALLOWED` when disabled, and
S5 additionally fails closed if an ALLOW decision omits the flag. S5 then
stores `PolicyID` / `PolicyReasons` on the request. The audit outbox writes
`Policy_ID`, `Policy_Decision` and `Policy_Reasons` with `REQUEST_RECEIVED`.

YAML fields (top level unless noted):

| Field | Meaning |
|---|---|
| `single_device_mode` | Deployment is single-GUI-device; requires exactly 1 approval and the decision echoes the flag. Load-time validation rejects `required_approvals` 0/2 globally or in any target group |
| `required_approvals` | `0/1/2`, default 1; target groups may raise it (but must stay 1 in single-device mode). `0` requires `auto_sign_allowed=true` |
| `auto_sign_allowed` | Policy permits the LocalGrant fast path; final auto-sign also requires a verified LocalGrant assertion (T11). A zero-approval request without a valid grant is rejected |
| `break_glass_allowed` | Policy permits pre-issued BreakGlass cache certificates |
| `require_approval_assertion` | Gate for the device-signed approval assertion, default `true`. `false` allows a token-only decision when no assertion is presented; a presented assertion is still verified and `authenticated_at` freshness is unchanged |
| `approver_routing.default_self` | GUI initiator is its own default approver |
| `approver_routing.designated` / `designated_device_uuid` | Fallback GUI device when self-approval/rules do not resolve |
| `approver_routing.fallback_after_seconds` | Policy-controlled fallback window, `1–300`, default 15; returned as `Decision.ApproverFallback` (no hard-coded 15s in S5) |
| `approver_routing.fallback_enabled` | Fallback kill switch, default `true`; `false` blocks non-routed same-Subject devices (and SERVICE-owner devices) with `403` instead of opening the request |
| `approver_routing.allow_cross_subject` | Monotonic primary-route switch, default `false`; when `true`, a different-Subject primary device is accepted only if resolved by `rules[]` or `designated_device_uuid` (never a body-supplied device). Does not affect the second approver |
| `approver_routing.secondary_device_uuids[]` | Additional routed approvers for two-person requests; merged with primary and matching rule devices into `Decision.ApproverDeviceUUIDs` |
| `approver_routing.rules[]` | Ordered routing rules; match `target_groups`, `cmdb_groups`, `idp_groups`, platform, client type, app context, connection mode, principals |
| `target_groups[].cmdb_groups` | Match CMDB target attributes |
| `target_groups[].idp_groups` | Additionally require an IdP subject group |

IdP/CMDB HTTP adapters receive the policy input and return
`{"idp_groups": [...], "cmdb_groups": [...], "values": {...}}`. The endpoint is
configured with `SSHCA_POLICY_ATTRIBUTE_URL`; without it, a non-nil empty
`StaticAttributeProvider` is installed and the service logs that group rules
cannot match. `SSHCA_POLICY_OPA_URL` enables OPA as an additional guard: YAML
remains the base policy, OPA can only deny/tighten, and every OPA timeout or
error fails closed. OPA receives the same IdP/CMDB groups as the YAML provider. `SSHCA_POLICY_OPA_TOKEN` / `SSHCA_POLICY_ATTRIBUTE_TOKEN`
set a Bearer token; timeouts are configured in seconds.

An OPA `ALLOW` never replaces the YAML decision. It may only tighten it: lower
`TTLCap`, raise `RequiredApprovals` (supplying an approver when it does), or
disable `AutoSignAllowed`. It cannot raise the cap, lower approvals, enable
auto-sign, or grant device approval capability. The YAML policy source is split
into `schema.go` (types and defaults), `validation.go` (load-time rules) and
`evaluate.go` (request evaluation); validation reuses `internal/domain` for
UUID, principal account, app-context, client-type and certificate-purpose
rules.

Fail-closed rules:

- Invalid input, unknown target, principal outside the allowlist, disallowed
  BreakGlass, TTL below the contract minimum, an invalid LocalGrant assertion,
  or unresolved approver returns a DENY decision. Provider/attribute transport
  errors return a DENY decision **and** an error; the caller must not issue.
- Auto-sign is only reported when both the policy allows it and a verified
  LocalGrant assertion is present; otherwise the request follows the normal
  approval count. The CA never signs offline.
- Zero approvals never bypass single-device mode: `single_device_mode=true`
  returns exactly one required approval or DENY. A policy that combines zero
  approvals with `auto_sign_allowed=false` is rejected at load, and a matched
  target group that disables auto-sign yields DENY rather than an unapproved
  ALLOW.
- A `LINUX_HEADLESS` initiator is never approval-capable. It must carry
  `Approver_Device_UUID` or match an approver rule; GUI self-approval is only
  applied when the registered client type is a GUI and approval-capable.
- Two-person approval (`required_approvals=2`) disables auto-sign and requires
  the second device to be policy-routed (`Decision.ApproverDeviceUUIDs`), not
  merely GUI-capable; single-device mode requires exactly one approval and every
  request/audit record carries `SINGLE_DEVICE_EXCEPTION` in `Policy_Reasons`.
- BreakGlass must be explicitly enabled by defaults or a matching target group;
  cache TTL is capped at 7 days (policy default 24h) and standard certificates at
  60 minutes. For `BREAK_GLASS_CACHE`, entitlement authorization replaces
  per-issuance human approval: `required_approvals` 0/1/2 and LocalGrant do not
  block or alter issuance, while the policy `break_glass_allowed` denial and
  provider errors remain fail-closed.

YAML test vectors live in `internal/policy/testdata/` and run in CI:

```bash
go test ./internal/policy -run 'TestPolicyVectors|TestEvaluate|TestOPA|TestHTTPAttribute'
go test ./...
go vet ./...
```

The YAML schema is strict: unknown keys, a target group that matches every
target (no `target_uuids`/`cmdb_groups`), invalid UUIDs, TTL caps outside the
contract range, `required_approvals` outside 0–2, `required_approvals=0` without
`auto_sign_allowed=true`, and any approval count other than 1 in
`single_device_mode` are rejected at load time.

## Certificate and approval API (S5)

`internal/api/certificates.go` owns the S5 route registration and options;
handlers are split by use case: `certificate_create.go`, `certificate_status.go`,
`certificate_pending.go`, `certificate_decision.go`, with wire mapping in
`certificate_mapping.go`, approval routing in `certificate_routing.go`, cursor
encoding in `certificate_cursor.go`, and error mapping in `problem.go`. Every
response is mapped into the generated `sshca.local/contract` types. The handlers
never hand-write a parallel wire DTO.

Contract tests in `internal/api/contract_*_test.go` load the real
`api/openapi.yaml` and `schemas/*.schema.json` from the contract checkout
(`SSHCA_CONTRACT_DIR`, or the sibling `../sshCA-center` layout). They validate
every request fixture, every implemented success/error response, and the
`problem.schema.json` code enum. `contract_examples_test.go` also validates the
contract's own valid and invalid examples, so the schema evaluator cannot pass
by being too permissive.

- `POST /v1/certificates` requires a device token plus mTLS. In v1 the
  authenticated device must equal `Initiator_UUID`; `TransportHop_UUID` is a
  declared forwarding peer that must resolve to an enrolled, non-revoked
  device with a matching hostname. v1 does not support hop-authenticated
  requests. The public key is
  parsed and, when supplied, its SHA-256 fingerprint is recomputed. `Idempotency-Key`
  is mandatory and scoped to the device.
- Policy is evaluated before persistence. A provider error or `DENY` is
  fail-closed: the request is persisted as `DENIED` with
  `Policy_ID`/`Policy_Decision`/`Policy_Reasons` (so the audit outbox records
  the denial) and the caller receives an RFC 9457 problem.
- On `ALLOW`, S5 validates the approval semantics before applying anything:
  single-device mode must return exactly 1 approval; zero approvals must carry
  `AutoSignAllowed=true` **and** a verified LocalGrant assertion, otherwise the
  request is rejected with `FORBIDDEN`. S5 then applies
  `Decision.EffectiveTTL`, `RequiredApprovals`, `SingleDeviceMode`,
  `ApproverFallback`, `ApproverFallbackEnabled`, `ApproverDeviceUUID` and
  `ApproverDeviceUUIDs`. `Decision.BreakGlassAllowed` is not persisted
  separately; `BREAK_GLASS_CACHE` bypasses approval routing and fails closed if
  an ALLOW decision lacks it. The routed approver is re-checked against the S2
  device table for GUI + `approval_capable` + Subject ownership.
  The CA never signs offline and never issues a zero-approval request without
  verified auto-sign authorization or an active BreakGlass entitlement.
- `GET /v1/certificates/{id}` returns the current status, supports
  `If-None-Match`/`ETag` 304 and `wait_seconds` long polling up to 25 seconds.
  A certificate is returned only for `ISSUED`.
- `GET /v1/approvals/pending` and `GET /v1/approvals/{id}` authenticate the
  approver token and call `DeviceService.AuthorizeApprover` before reading.
  Headless devices are rejected with 403. The routed GUI has a
  policy-controlled exclusive window (`Decision.ApproverFallback`), after which
  same-Subject GUI devices may see the request when
  `Decision.ApproverFallbackEnabled` is true; for a `SERVICE` request the
  service owner's devices are included too. The inbox also includes routed
  secondary approvers, is ordered by `(created_at, request_id)`, and uses an
  opaque cursor. Pending snapshots map audit facts to risk: when
  `IP_Resolution=AMBIGUOUS` (declared and observed public addresses cannot be
  reconciled), `risk.flags` carries both `SOURCE_IP_MISMATCH` and
  `IP_AMBIGUOUS` and `risk.level` is `HIGH`. `HIGH` rather than `CRITICAL` is
  deliberate: the device/approval chain is authenticated, but the network
  origin is unverifiable, so the approver must inspect the request.
- `POST /v1/approvals/{id}/decision` requires `expected_revision`, matches the
  body device UUID to the authenticated approver device, records the decision
  through the S1 state machine, then signs on `APPROVED`. `RecordApprovalActivity`
  runs after a successful decision. Two-person approval uses the S1 invariant of
  two distinct Subject UUIDs with at least one non-initiator, plus the API rule
  that the first decision is the primary route and the second is a routed
  approver device from `Decision.ApproverDeviceUUIDs`.
- Signing uses `signer.Issuer`; failures are stored as terminal `FAILED` with a
  contract failure code (`KMS_UNAVAILABLE`, `KMS_POLICY_DENIED`,
  `SIGNING_TIMEOUT`, `INVALID_PUBLIC_KEY`, `INTERNAL_ERROR`). The issued
  certificate is stored as the contract `IssuedCertificate` JSON so S6/S12 can
  parse serials for revocation.
- Requested `certificate_options` and policy metadata are persisted
  (`certificate_options`, `policy_decision`, `policy_denied` columns in
  migration `0003_s5_requests.sql`).

Approver tokens are verified through `ApproverAuthenticator`. `cmd/ca-service`
wires the internal HMAC manager as the development/local verifier; production
IdP federation and assertion verification remain follow-ups in `TODO.md`.
The internal manager issues approver tokens with their own
`SSHCA_APPROVER_TOKEN_TTL_SECONDS` lifetime (default 300s), bound to the GUI
device UUID, AMR and mTLS fingerprint. S5 must keep calling
`DeviceService.AuthorizeApprover` after token verification so a revoked or
non-approval-capable device cannot use an otherwise valid token.

## CA trust bundle and KRL (S6)

Migration `0010_s6_trust.sql` adds the internal `trust_events` stream and the
`bundle_version_seq`/`krl_version_seq` sequences. CA private keys never enter
Postgres; `ca_keys` stores only the OpenSSH public key, algorithm, fingerprint
and lifecycle metadata. Every CA key, bundle and KRL mutation runs in one
transaction under a Postgres advisory lock, so the "at least one `ACTIVE` key"
check and version allocation cannot race.

- `POST`-equivalent provisioning is the domain `TrustService.AddCAKey`; the
  management CLI lands in T56. Deprecation requires `deprecated_at`,
  `grace_period_ends_at` and `replaced_by_key_id`, and the grace floor is
  `deprecated_at + max TTL + clock skew`. Deprecating or revoking the last
  `ACTIVE` key fails with a stable domain error.
- `GET /v1/ca/public-keys` and `GET /v1/revocations/krl` require a device token
  and, when TLS is configured, a verified mTLS peer certificate. Bundles are
  persisted JSON with ETag `"bundle-<version>"`; KRLs are persisted binaries
  with ETag `"krl-<version>"`. Both return `304` for a matching
  `If-None-Match`. Once materialized, a GET never allocates a new version; the
  first GET may lazily create the initial bundle/empty KRL.
- A new KRL is allocated only when unassigned `pending_revocations` exist. All
  unassigned rows are stamped with the new version in the same transaction, and
  the KRL contains every revocation with `krl_version <= N` grouped by CA key,
  sorted and deduplicated. The response carries `X-KRL-Version` and
  `X-KRL-Generated-At`. A KRL bump also bumps the bundle because
  `revocation.krl_version` changed.
- The served KRL is **unsigned** (`KRL_SECTION_SIGNATURE` is never emitted).
  OpenSSH >= 9.4 rejects KRLs containing that section, and the frozen contract
  serves the binary over authenticated mTLS. Clients must install it through a
  privileged helper; the CA relies on mTLS, not a detached signature.
- `trust_events` records CA key/bundle/KRL changes with kind, version, key,
  actor, reason and time. It deliberately does **not** reuse the contract
  `AuditEvent`, which is bound to a `RequestID` and has no trust event types.
  **Accepted risk:** `trust_events` is not forwarded to S7 WORM and is not part
  of the hash-chained audit stream; it is protected by Postgres permissions and
  backup/retention controls only.

### Enrollment token bootstrap (`ca-admin enrollment-token issue`)

`ca-admin enrollment-token issue` provisions a one-time enrollment token via the
S2 `DeviceService` mechanism. It is the scriptable bootstrap/ops path used by
compose/E2E and release deployments; there is no enrollment-token HTTP API.

```bash
export SSHCA_DATABASE_URL='postgres://...'
ca-admin --dry-run enrollment-token issue \
  --device-uuid 22222222-2222-4222-8222-222222222222 \
  --client-type LINUX_HEADLESS \
  --subject-uuid 11111111-1111-4111-8111-111111111111 \
  --subject-account alice@corp.example.com \
  --subject-type HUMAN --ttl 1h --actor ca-operator

ca-admin enrollment-token issue \
  --device-uuid 22222222-2222-4222-8222-222222222222 \
  --client-type LINUX_HEADLESS \
  --subject-uuid 11111111-1111-4111-8111-111111111111 \
  --subject-account alice@corp.example.com \
  --subject-type HUMAN --ttl 1h --actor ca-operator \
  | sed -n 's/^token: //p'
```

- Required binding flags: `--device-uuid`, `--client-type` (`WINDOWS_GUI`,
  `LINUX_GUI`, `LINUX_HEADLESS` or `ANDROID_GUI`), `--subject-uuid`,
  `--subject-account`, `--subject-type` (`HUMAN` default, or `SERVICE`) and
  `--owner-subject-uuid` for `SERVICE` subjects (forbidden for `HUMAN`).
- `--ttl` defaults to `SSHCA_ENROLLMENT_TOKEN_TTL_SECONDS` or `24h`; the token
  is bound to the provisioned device, client capability, Subject binding and
  operator (`--actor` / `SSHCA_ADMIN_ACTOR` / `USER` / `LOGNAME`) and expires
  at `created_at + ttl`.
- Only the SHA-256 token hash and metadata are stored in `enrollment_tokens`.
  The plaintext token is printed **exactly once** as `token: <value>` on
  stdout; it is never written to stderr, logs, audit events or error messages.
  Scripts should capture stdout and avoid persisting it. `--dry-run` validates
  the binding, prints the planned metadata without a token and writes nothing.
- The CLI requires direct Postgres access (`SSHCA_DATABASE_URL` or
  `--database-url`). In production, enrollment-token issuance stays an
  MDM/CMDB responsibility delivered through this same operator path (or an
  equivalent seed tool calling `DeviceService.IssueEnrollmentToken`); the CA
  service itself never exposes a token-issuance endpoint.
- **Performance baseline note (T147):** token issuance is an operator-only,
  low-volume bootstrap path (`ca-admin`, one row per provisioned device), not
  on the per-request certificate or audit hot paths. Migration `0018` adds a
  single `created_by` column with a constant default to the low-volume
  `enrollment_tokens` table (no new index, join or scan); `CreateEnrollmentToken`
  still does one `INSERT` and `/readyz` runs one sign+verify probe per
  readiness request, not per client request. The reusable load/performance
  profile is T154 (`wuyuzaddd/ssh-ca-center#173`), which drives the real CA over
  HTTP/mTLS and consumes this bootstrap path; reviewers can re-run the focused
  token test with `go test ./internal/store/postgres -run TestIntegrationT147`.

### Management CLI (`cmd/ca-admin`)

`ca-admin` is the only supported write path for CA trust state outside the
service. It never creates or stores a private key: `key add` imports one
OpenSSH **public** key line (from `--public-key-file`, `--public-key`, or a
single positional file) plus `--key-id`, optional `--algorithm` and
`--not-before`. PEM/OpenSSH private key input is rejected before any repository
write.

```bash
export SSHCA_DATABASE_URL='postgres://...'
ca-admin --dry-run key add --key-id ca-2027-01 --public-key-file ca-2027-01.pub \
  --algorithm ssh-ed25519 --not-before 2027-01-01T00:00:00Z --actor ca-operator
ca-admin key add --key-id ca-2027-01 --public-key-file ca-2027-01.pub --actor ca-operator
ca-admin --dry-run key deprecate --key-id ca-2026-01 \
  --replaced-by-key-id ca-2027-01 --grace-period-ends-at 2027-01-02T00:00:00Z
ca-admin key deprecate --key-id ca-2026-01 --replaced-by-key-id ca-2027-01 \
  --grace-period-ends-at 2027-01-02T00:00:00Z --reason rotation --actor ca-operator
ca-admin key revoke --key-id ca-2026-02 --reason compromise --actor ca-operator
ca-admin bundle generate --output ca-bundle.json --actor ca-operator
ca-admin krl generate --output revoked_keys --actor ca-operator
ca-admin krl export --output revoked_keys
```

- Every command delegates validation and writes to `domain.TrustService`, so
  the last-ACTIVE guard, DEPRECATED replacement/grace floor, REVOKED reason and
  `trust_events` writes are identical to the HTTP/KRL path.
- `--dry-run` is read-only. It prints the key transition, planned bundle/KRL
  versions and each invariant check, and writes no key, bundle, KRL, trust event
  or output file. `bundle generate` forces a new immutable bundle version;
  `krl generate` assigns pending revocations in one transaction and
  `krl export` writes the current KRL.
- Exports use a temporary file plus rename, so a failed write never leaves a
  truncated bundle or KRL. The KRL binary is the same unsigned cumulative file
  served by `GET /v1/revocations/krl` and is parseable with
  `ssh-keygen -Q -l -f revoked_keys`.

## BreakGlass entitlement management (S12 / T133)

The CA CI contract pin is `contract-v1.5.3` (docs-only tag; the wire contract
baseline remains `contract-v1.5.0`, OpenAPI/Schema/Go models unchanged). Migration
`0016_s12_break_glass_entitlements.sql` adds
`break_glass_entitlements.reason` / `revocation_reason` and
`break_glass_cache.entitlement_id` with a partial uncleared index. Entitlement
records are retained indefinitely and are never auto-deleted.

- `POST /v1/break-glass/entitlements` requires mTLS + `adminToken` and a
  mandatory `Idempotency-Key`; it validates the v1.5 schema (UUID subject and
  1–5 unique targets, TTL 300–604800s, `not_before < not_after`, window
  ≤1296000s, `approved_by` 1–256 / `reason` 1–1024 with no NUL/CR/LF) and
  returns `201` with the bare entitlement. `entitlement_id` is a server-generated
  UUID; `created_at` comes from the CA clock.
- `GET /v1/break-glass/entitlements/{entitlement_id}` accepts either an admin
  token (any entitlement) or a device token whose registered Subject matches
  `subject_uuid` (targets are not checked). Unknown IDs, invalid IDs and
  Subject mismatches all return `404 BREAK_GLASS_ENTITLEMENT_NOT_FOUND`.
- `POST /v1/break-glass/entitlements/{entitlement_id}/revoke` requires mTLS +
  `adminToken` and a mandatory `Idempotency-Key` with body `{reason}` (1–1024,
  no NUL/CR/LF). In one transaction it loads the entitlement, atomically marks
  `revoked_at=now` / `revocation_reason=reason`, queues every unexpired
  uncleared cache certificate under the entitlement via
  `CreatePendingRevocation` (and the existing `CERTIFICATE_REVOKED` audit path
  when `request_id` is present), counts only newly inserted serials, and
  soft-clears all uncleared cache rows for the entitlement (expired rows are
  cleared but not queued; rows are never deleted). Any failure rolls back the
  whole transaction. A new key on an already-revoked entitlement returns `409
  BREAK_GLASS_ENTITLEMENT_ALREADY_REVOKED`.
- `status` is derived on every read, create response and replay:
  `revoked_at != nil => REVOKED`; else `now < not_before => SCHEDULED`;
  `not_before <= now < not_after => ACTIVE`; else `EXPIRED`. `now ==
  not_before` is ACTIVE and `now == not_after` is EXPIRED.
- Create and revoke idempotency scopes are persistent (no 24h expiry):
  `createBreakGlassEntitlement` and
  `revokeBreakGlassEntitlement:<entitlement_id>`. Idempotency lookup/conflict
  runs before field/window/revocation-reason validation and only the first
  execution validates the input. Same key + same request body replays the
  stored result (create `201`, revoke `200`, including after revocation) with
  `status` recomputed; same key + different body — even when the new body is
  itself invalid, such as a >15-day window or empty reason — is `409
  IDEMPOTENCY_CONFLICT`.
- Create/revoke do not add a contract `AuditEvent` type or write management
  rows to `audit_events`. After a successful transaction the CA emits an
  internal structured management audit record (`actor`, `entitlement_id`,
  `action`, `approved_by`, `reason`, revocation fields, count and result) to
  slog / the injectable management-audit hook.

### BreakGlass cache issuance and renewal (S12 / T134)

`BREAK_GLASS_CACHE` initial issuance and 6h renewal (a new request on the same
`POST /v1/certificates` endpoint; no cache list/renewal endpoint or
`replaces_request_id`) validate against the server clock:

- Missing/empty `break_glass_entitlement_id` is `400 VALIDATION_FAILED`;
  malformed/unknown ID or `SCHEDULED` entitlement is `422
  BREAK_GLASS_ENTITLEMENT_INVALID`; revoked wins over expired (`422
  BREAK_GLASS_ENTITLEMENT_REVOKED` / `BREAK_GLASS_ENTITLEMENT_EXPIRED`);
  Subject mismatch is invalid; Target outside `target_uuids` is `422
  BREAK_GLASS_TARGET_NOT_ALLOWED`. UUID comparisons are canonical
  case-insensitive.
- An ACTIVE entitlement plus policy `break_glass_allowed=true` sets
  `RequiredApprovals=0` and internal `EntitlementApproved=true`, moving the
  request directly `APPROVED` rev 1 (no approval row, LocalGrant or
  APPROVAL_GRANTED/grant fields) and then `ISSUED` rev 2; only
  `REQUEST_RECEIVED` and `CERTIFICATE_ISSUED` are emitted. Any presented
  `local_grant` is ignored after JSON decoding.
- `valid_after=now-30s`, `valid_before=now+effectiveTTL`, where effective TTL is
  `min(requested, policy break_glass_ttl_cap_seconds, entitlement.ttl_seconds,
  remaining window)`. Effective TTL/window below 300s or `valid_before >
  entitlement.not_after` returns `422 BREAK_GLASS_ENTITLEMENT_INVALID`;
  `now >= not_after` is EXPIRED. Requested `ttl_seconds` schema is unchanged.
- `MarkIssued` inserts the `break_glass_cache` row
  (`cache_id`, `entitlement_id`, authenticated initiator `device_uuid`,
  `request_id`, `serial`, `ca_key_id`, `expires_at=valid_before`) in the same
  transaction as the request transition and `CERTIFICATE_ISSUED` audit.
  BreakGlass cache transactions share one lock order, `device_uuid` then
  `entitlement_id` (Postgres transaction-scoped advisory locks; the memory
  store's global transaction mutex): entitlement revoke locks the entitlement,
  device revoke locks the device, and `MarkIssued` locks both before reloading
  the request, entitlement and device. Inside that transaction `MarkIssued`
  revalidates that the entitlement is still ACTIVE and matches
  Subject/Target/TTL/window, the device is not revoked, and
  `certificate.ValidBefore <= entitlement.NotAfter` (covering signer clock
  second-boundary drift); only then does it write `ISSUED`, cache and
  `CERTIFICATE_ISSUED`. A validation failure commits the terminal `FAILED`
  state (revision+1) with contract `IssuanceFailure.code=INTERNAL_ERROR`,
  `retryable=false`, a sanitized message and the existing `ISSUANCE_FAILED`
  audit, without writing cache or certificate; infrastructure failures such as
  a cache insert conflict still roll back so an APPROVED request can be
  retried. Replay/failure never inserts a cache row. `IssuedCertificate`
  carries `break_glass_entitlement_id` only for `BREAK_GLASS_CACHE`; legacy
  stored cache certificates backfill it from the request row or fail closed
  with `500 INTERNAL_ERROR`.
- Certificate-create idempotency is checked before entitlement/body
  revalidation: a same `Idempotency-Key`+body replay returns the stored result
  even after the entitlement is revoked or expired, while a same key with a
  different body (including an invalid one) is `409 IDEMPOTENCY_CONFLICT`.
- Entitlement revocation queues every unexpired cache serial for the next KRL
  and soft-clears rows (expired rows are not queued); expiry stops renewal
  without evicting unexpired cache certs; device revocation clears cache rows
  and queues unexpired serials through the existing `clear_break_glass_cache`
  path.

## Security invariants

- Device UUIDs never enter certificate Principals, KeyID or Comment. Principals
  are validated as account names and UUIDs are rejected.
- Only GUI clients are approval-capable; `LINUX_HEADLESS` is always false and
  S5 must call `DeviceService.AuthorizeApprover` before listing or deciding.
- Device enrolment tokens are stored as SHA-256 hashes only and are single-use.
  The client cannot set `approval_capable` or choose its subject binding.
- Device revocation invalidates both the device token (DB state check) and the
  mTLS certificate (TLS `VerifyConnection`), and queues unexpired certificate
  serials for the next KRL.
- Bearer JWT claims follow the T146 security baseline: device tokens carry
  `role=cli`, approver tokens carry `auth_time` plus the device UUID/AMR, and
  admin/device/approver roles/audiences/issuers are not interchangeable.
  Admin management calls still require mTLS. Device/approver tokens are bound
  to the registered device mTLS fingerprint (empty or corrupt stored
  fingerprints fail closed), and non-self device queries return the same 404 as
  a missing device.
- Signer, policy-provider and storage failures fail closed with stable problem
  messages; raw KMS/OPA/Postgres error text (which may contain internal URLs or
  credentials) is not returned to clients or written to audit events. Postgres
  connection loss maps to `503 SERVICE_UNAVAILABLE` and `/readyz` returns 503;
  caller cancellation/request deadlines are propagated and mapped explicitly
  (408/504) instead of being reported as a storage outage.
- Offline issuance remains forbidden. `BREAK_GLASS_CACHE` still requires the
  online CA, an ACTIVE entitlement, policy `break_glass_allowed=true`, and the
  entitlement Subject/Target/TTL/window constraints; entitlement approval
  replaces per-issuance human approval but never bypasses those checks.
