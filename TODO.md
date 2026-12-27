# TODO — /v1 CA service

> **Current status (2026-12-27):** S13 final closeout (T156,
> https://github.com/wuyuzaddd/ssh-ca-center/issues/175) on product `v1.0.0`,
> `integration/s13`
> `687b19d242444558b67c9102e59a3b13612ab423` (includes T171 PR
> https://github.com/wuyuzaddd/ssh-cert-authority/pull/20, T172 PR
> https://github.com/wuyuzaddd/ssh-cert-authority/pull/21 and T164 docs PR
> https://github.com/wuyuzaddd/ssh-cert-authority/pull/22) at docs-only
> `contract-v1.5.3` (contract commit
> `64c110d713f2c2c538900bc425860a11a4d6ea69`; wire `contract-v1.5.0` unchanged).
> T164 official staged S0→S1→S2 acceptance PASSED on 2026-12-27 on merged CA
> `c4d574ef35032c70848f4f704534f277854a0210` / `contract-v1.5.3` (S2 50k 3/3
> rounds; host compact evidence
> `/data/sshca-loadtest/evidence/t164-official-*-20261227T080211Z/`, S2 report
> SHA-256 `757a480d439adfbf0ded07d2ff2d436be9b9cf14ad615677a52b9bf3e52a80b0`,
> summary `68d5b6aa0f1fe642c690d7524430c20827e20db2c93ad04f75fbf239d2678b03`).
> T169 budgets/tune/durability are preserved. S3 100k has not been run and
> requires explicit user confirmation; S4 200k remains non-blocking; manual
> gates (real target-host sshd, real CA+mTLS Linux/Windows BreakGlass offline
> activation) remain not executed; production KMS/HSM auto key swap remains an
> operator follow-up; macOS CI is deferred/manual and not green; Android S14 is
> not started; Emergency CA is an optional product v1.1 milestone (not a contract
> version and no endpoints). T156 final verification/handoff and closeout
> CI/PR-merge disposition are tracked in local `.scratch/s13-handoff.md` and
> https://github.com/wuyuzaddd/ssh-ca-center/issues/175 (do not claim a future
> T156 branch CI run). Entries below retain their historical at-time status.

This file tracks follow-ups for the new `/v1` service built on top of the
`wuyuzaddd/ssh-cert-authority` fork. The legacy `sign_certd` package remains for
signer/certificate-encoding reuse only; it is not the `/v1` API.

## v1.1 and deferred scope (S13/T156 closeout)

Items explicitly outside the final S13 staged acceptance / deferred to the
optional v1.1 product milestone or operator follow-up (no S3/S4 or manual-gate
pass is claimed here):

- [ ] **Emergency CA (optional product v1.1 milestone)** — optional product
      v1.1 scope only; not a contract version change and no endpoints are added
      in `contract-v1.5.x` (wire remains `contract-v1.5.0`). Not implemented or
      claimed by S13.
- [ ] **Android S14** — not started; no Android acceptance claim.
- [ ] **macOS client CI** — deferred/manual and not claimed green by S13.
- [ ] **Production KMS/HSM automatic key swap** — operator follow-up; T151
      drills trust metadata lifecycle and a mock OpenBao two-key switch, not
      production KMS/HSM key creation/rotation automation.
- [ ] **SIEM/WORM connectors** — external SIEM forwarding and deployment-specific
      WORM/NAS connectors remain deployment/operator integration; internal WORM
      export, verification and retention tooling are delivered.
- [ ] **WORM `PurgeFiles` prefix-order gap** — pre-existing gap tracked in this
      file: prefix purge must verify/update the contiguous manifest/published
      chain prefix and anchor/head before deletion.
- [ ] **`audit.VerifyChainHead` production caller gap** — tracked in this file:
      needs an independently persisted expected head before wiring into
      startup/export/purge (deferred to S8).
- [ ] **Reverse-proxy mTLS** — tracked below: a TLS-terminating proxy must
      forward the verified client certificate and the service must validate it;
      do not trust a bare header.
- [ ] **Manual acceptance gates (not executed)** — real target-host sshd manual
      end-to-end acceptance and real CA + client BreakGlass offline activation
      (Linux/Windows) remain unexecuted; record date/operator/commit/tag/
      environment/evidence in the handoff/release record before claiming them.
- [ ] **S3 100k staged profile / S4 200k legacy stretch** — S3 has not been run
      and requires explicit user confirmation after S2; S4 200k legacy `full`
      remains a non-blocking stretch. T164 official S0→S1→S2 PASS on merged
      `c4d574e` / `contract-v1.5.3` is the current target result.
- [ ] **Other existing CA TODO items** — remain open as listed in this file:
      OPA approval-capability gating, device attestation, idempotency cleanup,
      OpenAPI generated types, device CA key HSM/rotation, contract type
      sourcing in CI, revocation notifications to GUI peers, strong process
      binding, and the remaining unchecked entries above/below.

## v2 follow-ups

- [ ] **Strong process binding** — LocalGrant `process_identity` is
      client-enforced in v1; the CA only verifies the signature and has no
      request-side process field. Add OS/TPM-signed process measurement and
      request-side binding in v2.

## S1 follow-ups

- [x] **S5 HTTP handlers** — certificate create/poll, approval
      list/detail/decision, policy evaluation, TTL/approval clamping, ETag/304,
      long polling and RFC 9457 mapping implemented in `internal/api`. Requests
      persist `PolicyID`/`PolicyDecision`/`PolicyReasons`; policy denials are
      stored as `DENIED` so the audit outbox records the reason. (2026-12-10 S5)
- [x] **S2 devices/subjects** — one-time enrolment tokens, internal device mTLS
      CA, HMAC device tokens bound to the certificate fingerprint, server-decided
      `approval_capable`, revocation to the next-KRL queue, BreakGlass cache
      clearance, 60/30-day approval-capability sweeper and real-TLS integration
      tests. (2026-12-10 S2)
- [x] **S3 policy provider** — built-in YAML policy, optional OPA HTTP provider
      and IdP/CMDB attribute adapters implemented in `internal/policy`, with
      data-driven vectors in `internal/policy/testdata/`. (2026-12-10 S3)
- [x] **S3 policy config wiring** — `cmd/ca-service` loads `SSHCA_POLICY_FILE`,
      installs a non-nil IdP/CMDB `AttributeProvider`, and optionally enables an
      OPA guard (`SSHCA_POLICY_OPA_URL`). Per-request fallback and
      single-device fields flow into S5 and are persisted. (2026-12-10 S3-FIX)
- [x] **S4 signer** — `internal/signer` now has file/ssh-agent, OpenBao Transit,
      retained GCP KMS, PKCS#11 placeholder, production backend guard, stable
      error codes, TTL clamping and OpenSSH certificate assembly. Unit tests use
      a local fake/real key and `ssh-keygen -L`; no live KMS integration test was
      run. (2026-12-10 S4)
- [x] **S6 trust** — `internal/domain` now owns CA key lifecycle
      (ACTIVE/DEPRECATED/REVOKED), monotonic bundle versions, cumulative
      unsigned OpenSSH KRL generation and the internal `trust_events` stream.
      `GET /v1/ca/public-keys` and `GET /v1/revocations/krl` require deviceToken
      + mTLS and support ETag/304. Migration `0010_s6_trust.sql` adds
      `trust_events` plus `bundle_version_seq`/`krl_version_seq`. (2026-12-12
      T55)
      **Accepted risk:** `trust_events` is protected only by Postgres
      permissions and backups; it is not part of the S7 WORM/hash-chain audit
      path. See `CA-SERVICE.md`.
- [x] **S6 management CLI** — `cmd/ca-admin` imports CA public keys (never
      private keys), deprecates/revokes keys through `domain.TrustService`,
      forces bundle versions and exports/parses cumulative KRLs.
      `--dry-run` prints planned versions and invariant checks without writing
      keys, bundles, KRLs, trust events or export files. (2026-12-12 T56)
- [x] **S7 audit forwarder** — `audit_events.outbox_state=PENDING` rows are
      forwarded to WORM/SIEM with hash-chain verification. `cmd/ca-audit-export`
      (or ca-service when `SSHCA_AUDIT_EXPORT_DIR` is set) projects each row
      through `audit.ProjectEvent` — the stored `payload` is an internal shape,
      so contract keys are allowlisted and chain metadata comes from the
      columns — then writes the T57 JSONL envelope, fsyncs, renames and stores a
      detached SHA-256 sidecar; `cmd/ca-audit-verify` rechecks checksums, the
      chain and batch signatures offline. `POST /v1/audit/events` additionally
      validates every uploaded event against the full frozen
      `audit-event.schema.json`, keeps exact event replays idempotent and
      rejects event_id reuse with a `422` whole-batch conflict. (T58, T63)
- [x] **S7 legacy/partial export hardening** — a legacy T57/T58 envelope with
      a `batch` object is now rejected as unverifiable (`LEGACY_BATCH`) instead
      of passing on signature alone; only chain-only legacy streams still
      verify. Batch claims are all-or-nothing: a published/waiting row (first or
      tail) or a chain gap sets a `Problem`, and `exportHeader` checks
      `event_count == len(events) == signed canonical event count`, so a partial
      batch never becomes an immutable file. The exporter and `PurgeFiles` share
      a `.audit-export.lock` flock around manifest load-modify-save. (2026-12-13
      T65)
- [x] **S7 UUID identity and retention hardening** — `ca-audit-export
      -action purge -worm-retention 0` now treats zero as purge-disabled,
      matching ca-service's `> 0` guard, and prints an explicit message. The
      batch advisory lock uses `audit.UUIDValueKey`, and memory audit
      event/tombstone/batch lookups plus in-batch dedup compare UUID values, so
      uppercase/lowercase spellings are one identity; Postgres uuid semantics
      are unchanged. (2026-12-13 T68)
      **Release note:** audit data written before T66 with uppercase signed
      UUIDs may have hashed the lowercase column spelling and needs a rebuild
      from source or manual review; the integration branch has no production
      legacy rows/files and gets no automatic migration.
- [ ] **S7 production chain-head verification (S8)** — `audit.VerifyChainHead`
      has no production caller today. Wiring it into startup, export or purge
      needs an independently persisted expected head; defer the decision and
      integration to S8 rather than adding a test-only helper call.
- [ ] **S7 prefix-order-aware WORM file purge** — pre-existing gap, not fixed by
      T153: `internal/worm.PurgeFiles` deletes any `*.jsonl` older than the
      mtime cutoff (except `manifest.jsonl`) without checking contiguous
      manifest/published chain-prefix order. A file purge must verify the
      deleted files form a contiguous chain prefix from the current anchor and
      update the persisted anchor/head accordingly before it can be trusted not
      to leave an unverifiable WORM tail.
- [x] **S12 BreakGlass entitlement management (T133)** — contract-v1.5.0 pin,
      migration `0016_s12_break_glass_entitlements.sql`, Postgres/memory
      entitlement persistence and status derivation, and the three management
      endpoints (`POST/GET/revoke /v1/break-glass/entitlements`) with mTLS/token
      auth, persistent idempotency, transactional revocation-to-KRL/cache
      soft-clear, and internal structured management audit (no new contract
      AuditEvent). (2026-12-16 T133)
- [x] **S12 BreakGlass activation audit ingestion (T135)** — mirror the
      contract-v1.5.0 `AuditEvent` activation fields/conditions, accept
      RFC3339 offset wire timestamps at parse time and normalize them to UTC
      RFC3339Nano for canonicalization/comparison (malformed timestamps still
      fail the whole batch with `400`), reject
      `EventTime > RecordedAt` / `RecordedAt > batch.sent_at` per event with
      `202` receipt `VALIDATION_FAILED` (no new receipt code, no per-event
      signature, historical `EventTime` allowed), and version the audit
      projection (`projection_version=3`, migration
      `0017_s12_audit_projection_v3.sql`) while freezing v1.3/v1.4 hashes.
      (2026-12-16 T135)
- [x] **S12 BreakGlass cache issuance/renewal and revocation (T134)** —
      `BREAK_GLASS_CACHE` issuance/renewal on `POST /v1/certificates` enforces
      ACTIVE entitlement/Subject/Target/TTL/window and policy
      `break_glass_allowed`, bypasses per-issuance approval/LocalGrant for
      `required_approvals` 0/1/2 with no forged grant/approval audit, writes
      `break_glass_cache` atomically with `MarkIssued`/`CERTIFICATE_ISSUED`,
      maps the v1.5 error codes, backfills or fails closed legacy certificate
      responses, and integrates entitlement/device revocation with KRL queueing.
      (2026-12-16 T134)
- [ ] **Idempotency cleanup** — records carry `expires_at` but S1 has no delete
      job. Add a periodic cleanup task with a safe grace period.
- [x] **CI Postgres** — `policy-ci.yml` runs a `postgres:16-alpine` service with
      `SSHCA_TEST_DATABASE_URL` and fails when an `Integration` test is skipped.
      (2026-12-12 T52)
- [ ] **OpenAPI generated types** — S2 device endpoints import the frozen
      contract module (`sshca.local/contract`) instead of hand-writing DTOs.
      When S5 exposes the remaining HTTP routes, use the fixed OpenAPI Generator
      version from `sshCA-center/docs/CONTRACT-VERSION.md` for the whole surface;
      do not hand-write a second DTO. See the S2 follow-up on CI checkout.

## S2 follow-ups

- [x] **S5 approval guard wiring** — certificate requests call
      `AuthenticateDevice`; approval list/detail/decision call
      `AuthorizeApprover`; `RecordApprovalActivity` runs after a successful
      decision. Headless devices receive 403. (2026-12-10 S5)
- [x] **Device-management audit contract** — resolved in contract v1.4.0
      (wuyuzaddd/ssh-ca-center#113) as the separate `DeviceLifecycleEvent` stream
      (`DEVICE_ENROLLED` / `DEVICE_REVOKED` / `APPROVAL_CAPABILITY_REVOKED`),
      not merged into `AuditEvent`; CA persists `device_events` and implements
      `GET /v1/devices/{device_uuid}/events` (with `GET /v1/devices/{device_uuid}`
      status) while emitting `CERTIFICATE_REVOKED` per queued serial.
- [x] **Policy-gated approval capability** — `approval_capable` is
      `token.client_type.IsGUI() && policy.AllowsApprovalCapability(...)`;
      body values are consistency-only. The built-in YAML policy exposes
      `approval_capability.allow`, policy errors fail closed, and denial reasons
      are recorded on the `DEVICE_ENROLLED` audit event. (T03)
- [ ] **OPA approval-capability gating** — `GuardedProvider` delegates the
      device capability decision to its YAML primary. An OPA-only deployment
      cannot yet deny approval capability; add a dedicated OPA capability query
      before relying on OPA for device posture.
- [ ] **Device attestation** — the enrolment schema accepts `attestation`, but
      S2 does not verify TPM/device attestation. Add verification and risk
      flags before relying on it for approval capability.
- [x] **Enrolment token provisioning CLI (S13/T147)** — the contract has no
      HTTP endpoint for issuing one-time tokens; `ca-admin enrollment-token
      issue` is the scriptable out-of-band bootstrap/admin path (binding
      validation, hash-only storage, `created_by` operator metadata, plaintext
      printed once and never logged). Production issuance remains an MDM/CMDB
      responsibility delivered through the same operator path; integrating a
      specific MDM/CMDB connector is deployment-specific and not part of the
      frozen contract. (2026-12-16 T147)
- [x] **Readiness probes (S13/T147)** — `/healthz` stays liveness; `/readyz`
      now checks Postgres and performs a live signer/KMS sign+verify probe,
      failing closed with `503 SERVICE_UNAVAILABLE` Problem without leaking
      errors or secrets. Both remain internal ops endpoints outside the client
      OpenAPI contract; no `/metrics` listener was added. (2026-12-16 T147)
- [x] **Compose trust-lifecycle E2E (S13/T151)** — `scripts/trust-lifecycle-e2e.sh`
      covers device revocation linkage/concurrency (mTLS/token invalidation,
      pending-request fail-closed issuance, BreakGlass cache clearance, KRL
      queueing, device/audit events, real POST renewal and BreakGlass renewal
      workers; real-Postgres renewal/expiry-retention-purge race in T151
      integration tests), KRL ETag/304/`X-KRL-*`/`ssh-keygen -Q` and real Target
      sshd revoked-certificate rejection with mandatory revoked-key log
      assertion, and the four-phase CA public-key rotation/rollback drill via
      `ca-admin` + HTTP bundle/KRL with the production premature-contraction
      refusal (`ErrCAKeyGraceActive`), deterministic post-grace fixture
      (applied only after the refusal is proved), operator Target-trust
      convergence/contraction check, KRL safety, and a real two-key mock
      OpenBao signer switch proving old DEPRECATED/REVOKED signer fail-closed
      readiness/issuance and new ACTIVE signer issuance with CA key-id/
      fingerprint verification, with check+sign serialized against trust
      mutations on the same trust advisory lock. Standard `MarkIssued` now
      locks/revalidates the initiating device on the per-device authority lock
      and fails closed terminally (`FAILED INTERNAL_ERROR`/`ISSUANCE_FAILED`,
      no certificate) when the device is missing/revoked first. No wire
      contract change. **Performance gate (historical T151 status):** T151 itself
      does NOT satisfy the contract `docs/performance-baseline.md` §5 rerun/cite
      requirement; historical T154 evidence predates T151 and failed thresholds.
      Final staged S0→S1→S2 acceptance was later recorded by T164 on 2026-12-27
      on merged `c4d574e` / `contract-v1.5.3` (see docs/performance-testing.md
      and the T164 entry below). (2026-12-16/17 T151)
- [x] **Compose integration stack and zero-to-deploy smoke (S13/T148)** —
      root `compose.yaml` + `deploy/compose/` start Postgres, the real CA
      service, mock OpenBao Transit KMS, mock IdP/CMDB attributes and a Linux
      Target sshd with runtime-generated secrets/dev certs in least-privilege
      local volumes, `ca.env`/`policy.yaml` samples free of secrets, T147
      `ca-admin enrollment-token issue` bootstrap and
      `scripts/compose-smoke.sh` (readiness, enrollment, mTLS bundle/KRL,
      Target sshd trust, fail-fast diagnostics and cleanup) wired into public
      CI. Postgres data/WAL stay in the local Docker volume; mock components are
      development-only boundaries documented in `deploy/compose/README.md`.
      (2026-12-16 T148)
- [x] **Release deployment docs, production config sample and upgrade/rollback smoke (S13/T155)** — added `docs/deployment.md` with prerequisites, secret/KMS/IdP boundaries, Postgres local data/WAL vs NAS, zero-to-deploy, live-stack post-upgrade verification commands **distinct from isolated smoke scripts**, backup/upgrade/rollback limits (no automatic rollback, forward-only migrations), historical at-time performance-not-met/staged-acceptance-pending note (superseded by T164 official S0→S1→S2 PASS on 2026-12-27 on merged `c4d574e` / `contract-v1.5.3`) and unexecuted manual gates; added non-secret `deploy/production/ca.env.example` (production `openbao-transit`, no mock endpoints/secrets); linked from `deploy/compose/README.md`; added `scripts/upgrade-rollback-smoke.sh` (isolated fresh per-run project/unique image tags, enrollment, deterministic previous-schema fixture [initially 0017 with migration 0018 omitted; updated by T165 to the 0018 boundary with migrations 0019–0023 reverted; now 0019–0024 reverted by T161, including `append_seq`, secondary-route and shared-lock function backfill checks], `pg_dump` backup with DSN mounted via 0600 temp file rather than host args/inspect env, current-image real forward migrations through `0024` preserving device/bundle/KRL/audit state, pre/post-upgrade audit events verified offline with `ca-audit-verify`/`ca-audit-export -action verify`, scratch + live backup-restore rollback; does not claim previous-binary image rollback or arbitrary schema downgrade) wired into `compose-smoke.yml` and asset tests. Verified locally: `scripts/agent-test.sh`, `scripts/compose-smoke.sh`, `scripts/upgrade-rollback-smoke.sh`. (2026-12-17 T155)
- [ ] **Load harness and performance acceptance (S13/T154)** —
  Implementation delivered: `cmd/ca-loadtest` + `internal/loadtest` +
  `scripts/loadtest.sh` drive the real CA over HTTPS/mTLS with deterministic
  bulk seeding and the staged profiles (`smoke`, `stage0-5k`, `stage1-20k`,
  `stage2-50k`, `stage3-100k`, CI 50k `ci`; contract pin synced to
  `contract-v1.5.3`; T169 aligned the harness environment/budgets/local-path
  rules to contract-v1.5.3; T160 aligned the profile
  table, mixed workload, audit batches ≤500,
  controlled bundle ETag change via external `ca-admin`, bundle/KRL/status
  conditional requests, pending 200 snapshot requests), streamed WORM export
  verification via the shared `worm.VerifyDirectoryFromWithKeys` verifier plus
  exact membership/chain-head checks, fail-closed resource/storage budgets,
  per-round WORM/report/sliced-log archives, local staging/transient cleanup,
  environment/hardware-deviation reporting, and external HTTP/mTLS E2E +
  failure-path tests. PR CI runs the lightweight smoke workflow on every PR and
  the real CA E2E job; the CI workflow runs the contract §2.2 50k
  medium-load `ci` profile;
  local/release runbook is `docs/performance-testing.md` (local non-CI
  work/evidence use the resolved allowed local root—VM ext4 root via
  `SSHCA_LOADTEST_LOCAL_ROOT` or legacy `/data` ZFS—with fail-closed path
  validation and `storage-environment.json` metadata; CI uploads evidence
  artifacts; explicit off-reference local paths are recorded in `report.notes`;
  no NAS fallback; Postgres/WAL local; T160 measurement-correctness fixes and
  T169 contract-v1.5.3 budget/tune/path alignment in place).
  **Status: T164 official staged S0→S1→S2 acceptance PASSED on 2026-12-27 on
  merged `c4d574e` / `contract-v1.5.3` (S2 3/3 rounds, evidence
  `/data/sshca-loadtest/evidence/t164-official-*-20261227T080211Z`; see
  docs/performance-testing.md); S3 100k not run and requires user
  confirmation; S4 200k non-blocking; earlier historical CI-scale FAIL and
  T157 full-profile FAIL 0/3 retained below.** Historical
  pre-review artifacts: smoke PASS at
  `5c92cfa5b9ff5830e8d81ad6f6f9b55720dff917`
  (`/mnt/sshca-nas/tmp/sshca-s13/T154-smoke/report.json`, SHA-256
  `66baf908ed7e325b4e63cbfa598b6d7540f3a341b03e60010dc564f093d85ffd`);
  historical CI-scale report at
  `5a558276e9e634b533bdf862f1ecc76df91993dc`
  (`/mnt/sshca-nas/tmp/sshca-s13/T154-ci/report.json`, SHA-256
  `a2ef0cb27d08c59481df4464ce7cd4185c16229acd3a7d9ee5ba4fb2bcedbf41`) **FAILED**
  with observed deviations: legal success 0.1337 (4,010/30,001), HTTP
  throughput 33.42 req/s (target ≥247.50), audit 56.25 events/s (target
  ≥1,237.50), p95 5,026.6 ms, harness peak CPU 2.671/2.0 cores, audit accepted
  16,250/66,500 events (missing 49,750, export incomplete). The report records
  these threshold failures and does not evidence host contention (earlier
  attribution to `5c92cfa`/contention corrected). Post-review NAS evidence:
  smoke PASS at `f35f60b4dba093ec47f6b37e03e11e364ab3be83`
  (`T154-smoke-review-20261216T145346Z/report.json` SHA-256
  `7df0d0e385c3caf00925328c54a90d0e1cc20eff4ae35c9ccf04cbc4fff9dcd8`;
  `T154-smoke-ci-review-20261216T145444Z/report.json` SHA-256
  `eae604c8e0bd8a3598eed9b02b80ba814278ed528090aed2314b301b4bdec35d`);
  post-merge smoke PASS at `008347b43c2f756c0d89ffb7966d16a392b42bf0`
  (`T154-smoke-review-postmerge-20261216T150754Z/report.json` SHA-256
  `3fa6c8fd0ca1ed697148c83d60824adff943929ff0e840a334520a82732b1808`,
  `round-1/archive.json` SHA-256
  `fa52141f361836898cd3e97b936a30f9b00fdc3c445f5c534a871b2ab8bf251b`);
  post-review CI-scale **FAIL** at `f35f60b4dba093ec47f6b37e03e11e364ab3be83`
  (`T154-ci-review-20261216T145552Z/report.json` SHA-256
  `b2ff8a0b6375ff30af6ad43190c7e83cc4e0a7b0924307e7dbcbbc1caef46fd2`: legal
  success 0.1658, HTTP throughput 40.23 req/s, audit 125 events/s, p95
  5,005 ms, audit accepted 29,750/68,750, export incomplete, harness peak CPU
  2.354/2.0 cores, cleanup PASS). Historical T154/T156 artifacts above did not
  produce a passing release full profile; the historical T157 full profile on
  `/data` later ran 3 rounds and FAILED 0/3 (see T157 below). Preserve those as
  historical; the final staged target was subsequently recorded by T164
  official S0→S1→S2 PASS on 2026-12-27 on merged `c4d574e` / `contract-v1.5.3`.
  Legacy 200k `full` remains a non-blocking stretch and is not claimed passed.
  Contract docs-only errata (no wire/API/schema change; `contract-v1.5.1` tag
  not moved): `GET /v1/approvals/pending` is a 200 snapshot with no ETag/304
  semantics; baseline §2.1/§3/§4 and the harness assert 200-only and the
  misleading pending conditional metrics/gap were removed; baseline §1.3 now
  explicitly documents the shared-runtime exception (shared runtime TLS/token/
  mock keys are run-scoped, no per-round key files exist, per-round cleanup
  archives sliced live logs with hashes, truncates/vacuums transient DB state
  and removes local staging, and shared runtime keys/logs are removed at run
  exit). (2026-12-16 T154)
- [ ] **Staged harness profiles and measurement-correctness fixes (S13-fix-4 / T160)** —
  Implemented on `fix/t160-harness-staged-profiles`: contract-v1.5.2 staged
  profiles `stage0-5k`/`stage1-20k`/`stage2-50k`/`stage3-100k`, CI 50k
  `ci` profile (250 req/s, 1,250 events/s, batch 500, PG ≤2 GiB/temp ≤0.5 GiB),
  unchanged `smoke`/legacy `full`, explicit endpoint-rate arithmetic; CPU/RSS
  sampler timestamps anchored to read instant with ≥1 s rolling cumulative
  windows, detected affinity/cgroup cap clamp, measurement-window-only
  component budgets with warmup/post-window/export/cleanup phase reporting and
  storage probe decoupled into its own goroutine; open-loop scheduler with
  `ceil(rate * MaxRequestTimeout) + 64` bounded per-endpoint slots and explicit
  `dispatch_timeout` failure classification (no silent `scheduler_queue_full`
  drops, `request_flow.dropped == 0`); machine-readable
  endpoint×phase×error-class error counts and bounded per-endpoint+phase
  failure samples; explicit latency denominator; measurement-only audit
  integrity/export assertions with separate warmup/post-window accounting and
  distinct never-sent dispatch timeouts vs sent-unaccepted batches (ledger add
  before HTTP); docs/runbook updated. Regression tests cover profile table,
  sampler artifact/cap, blocking-storage isolation, scheduler capacity/drops,
  warmup audit leakage, failure aggregation/sample bounds, audit accounting/
  report JSON. Review fixes (`94e07a1`, `55b29b7`) also use `memory.current`
  for cgroup per-phase RSS with cumulative `memory.peak` only as separate
  `full_round_peak_rss_bytes` (per-round) and `cumulative_memory_peak_bytes`
  (container-lifetime), preserve `raw_peak_cpu_cores` for budget evaluation
  and `RESOURCE_SAMPLING_ANOMALY` above physical affinity cap,
  fail closed on scheduler cancellation (`unscheduled`/`context_cancelled`,
  `CONTEXT_CANCELLED`/`SCHEDULER_INCOMPLETE` flow reconciliation), read
  process-wide `/proc/<pid>/stat` after tree discovery to avoid read-skew CPU
  peaks, bump report schema to `1.1`, and correct stale pre-T160 caveats;
  added fake-cgroup phase-isolation, raw CPU over-budget/anomaly, late
  cancellation and real-CA/WORM warmup-audit-failure E2E tests. Verified
  locally: full `scripts/agent-test.sh ./...` with isolated Postgres,
  `scripts/agent-test.sh -race -count=5 ./internal/loadtest/...` (green),
  and `/data` evidence at commit
  `55b29b746deb982f3971226d0fb94099fa077f1e`:
  `t160-review-smoke-20261219T085737Z` **PASS** (`report.json` SHA-256
  `7f23719d92850996de293692aee7add86c655df9852104e7e1e160b9f7940f9a`) and
  `t160-review-stage0-5k-20261219T085822Z` **PASS** (1 round; `report.json`
  SHA-256
  `30cf65ec33026af857e84ea1e99540d6c8d46a0004a566ed64f7e6de001bfbb7`;
  success 1.0, 0 5xx, 249.95 req/s, 1,250 events/s, audit 150k/150k verified,
  resources/cleanup PASS, no anomalies/dispatch_timeout/dropped; p95/p99
  228.56/486.05 ms near 250/500, audit p95 480.50 ms near 500). Earlier
  pre-fix evidence at `3cb7705` had smoke PASS and stage0 FAIL latency only
  (reports retained on `/data` and documented in docs/performance-testing.md).
  Staged S0–S4/S2 acceptance was later recorded by T164 official S0→S1→S2 PASS
  on merged `c4d574e` / `contract-v1.5.3` (2026-12-27; see T164 below); legacy
  200k `full` is a non-blocking stretch. Fail-before temporary probes at `ad4f7a4` and
  review baseline `e6ffe60` failed staged profiles/CI 50k, warmup audit
  leakage, failure-sample starvation, `scheduler_queue_full` drops, sampler
  23.38/12-core overreport, cgroup `memory.peak` leak and cancellation
  fail-open; pass-after targeted/E2E tests green (logs
  `/tmp/opencode/t160-fail-before.log`,
  `/tmp/opencode/t160-review-fail-before.log`,
  `/tmp/opencode/t160-review3-full-test.log`,
  `/tmp/opencode/t160-review3-race-loadtest.log`,
  `/tmp/opencode/t160-final-agent-test.log`). Second re-review fixes
  (`0e98480`) restore per-thread schedstat ns CPU sampling with tight counter
  anchoring and mode-resolution tolerance (tick-quantized 4.01 boundary
  passes, 4.02/4.2 fail), rename/separate per-round
  `full_round_peak_rss_bytes` from container-lifetime
  `cumulative_memory_peak_bytes`, include `unscheduled` in summary flow lines,
  and refresh stale logs/docs. Third re-review fix: fallback `/proc/<pid>/stat`
  jiffy tolerance now scales with the number of independently quantized
  process counters carried in `resourceSample` metadata (2-process 1.02
  passes at 1-core budget/cap, 1.03 fails; statm/RSS excluded from the weighted
  tick window; dead `readCgroupCPUQuota` removed; latest targeted/full/race
  logs `/tmp/opencode/t160-rereview4-pass-after.log`,
  `t160-rereview4-full-test.log`, `t160-rereview4-race-loadtest.log`;
  smoke PASS at commit `418e1ec` in
  `/data/sshca-loadtest/evidence/t160-thirdreview-smoke-20261219T094338Z`,
  `report.json` SHA-256
  `de2e4d509b3133cb27a663ec928cf0b2cd6ab77477393df894fcb744b9cf584e`).
  Merged `origin/integration/s13` (`8fb4e16`,
  T161 shared trust lock migration `0024` and docs) at merge commit
  `b789e974af93438348c5ac363372bd0351fccd94`, preserving T161/T160 docs.
  Final validation: full `scripts/agent-test.sh ./...` with isolated
  Postgres PASS, `-race -count=5 ./internal/loadtest/...` PASS (253.1s),
  contract wrapper (with isolated DB) PASS, logs under
  `/tmp/opencode/t160-rereview-*.log` including
  `t160-rereview-pass-after.log`; `/data` smoke PASS
  (`t160-rereview-smoke-20261219T092537Z`, `report.json` SHA-256
  `f820869002e24971623095b4b4773eaed45cd1baa71420e941ee7b6f9bee8c2a`) and
  stage0-5k single-round latency-only FAIL
  (`t160-rereview-stage0-5k-20261219T092629Z`, `report.json` SHA-256
  `683e2c35b360aa115c113ef2d00af5f40ea64984ccb5e375f4928abfba33a1f5`;
  success 1.0, 249.78 req/s, 1,245.83 audit events/s, resources PASS/no
  anomalies, no dropped/dispatch_timeout; p95/p99 311.11/736.77 ms, audit
  p95/p99 605.12/1,216.90 ms). Earlier `55b29b7` smoke/stage0 PASS evidence
  remains separately documented in docs/performance-testing.md. Historical
  at-time note: T164 staged S2 acceptance was then pending; the T164 official
  S0→S1→S2 acceptance later PASSED on 2026-12-27 on merged `c4d574e` /
  `contract-v1.5.3` (see T164 below). S4 legacy full is non-blocking and not
  claimed passed. (2026-12-19 T160)
- [ ] **Audit batch performance remediation (S13-fix-1 / T157)** —
  Implemented bulk audit ingest/outbox-link/query-canonicalization/harness
  performance work on `fix/t157-s13-audit-batch-performance` with unchanged
  wire/API/schema/event/error/receipt semantics, profile and thresholds, and
  local harness data now defaults to the tuned `/data` volume (CI keeps runner
  temp/artifact paths; explicit off-volume paths recorded in `report.notes`;
  NAS auto-detection/fallback removed). Verified at commit
  `37c663ab26186b8f07a000c73e041f890e91f3cd` on `/data`: full Go suite + race
  targeted green, local smoke PASS (`smoke-20261219T022313Z`), CI-scale PASS
  (`ci-20261219T022354Z`), and release full profile **FAIL 0/3**
  (`full-20261219T023151Z`, `report.json` SHA-256
  `b7128d2a85a5089af440369fe61881cbd8f9f786bf5abafcd0f0462ff9afee6b`):
  legal success 0.808–0.830, HTTP throughput 804–826 req/s (target ≥990),
  audit 4,848–4,993 events/s, interactive p95 2.28–2.48 s, audit p95 2.06–2.24 s,
  timed-out audit requests missing 2.5k–19k events/batches, Postgres data+WAL
  7.64–7.74 GB (budget 4 GiB), resource budget violations, and ZFS checkpoints
  taking 445–618 s per ~1.1 GB during each 15–39-minute export/verify phase.
  Cleanup passed all rounds (0 leftovers, workdir/container removed). Blocker:
  mutation-path starvation on `audit_chain`/outbox-linker under 5k events/s
  against the fixed 4-CPU CA/Postgres budgets plus storage budget/checkpoint
  behavior on ZFS `/data` vs reference ext4 SSD. This is a historical failure
  (full baseline was NOT met at that time); T171/T172 later fixed the stale
  plan-cache defects and T164 official S0→S1→S2 PASSED on 2026-12-27 on merged
  `c4d574e` / `contract-v1.5.3` (see T164 below). (2026-12-19 T157)
- [x] **Shared issuance trust lock (S13-fix-5 / T161)** — migration
  `0024_s13_shared_trust_lock.sql` replaces the body of
  `sshca_lock_trust_and_get_ca_key` with `pg_advisory_xact_lock_shared` on the
  trust advisory key `1397966915` (published `0023` unchanged). Ordinary
  issuance paths funnel through the guarded issuer (`LockTrustAndGetCAKey`,
  with no exclusive `LockTrust` fallback) so decision, LocalGrant auto-sign and
  BreakGlass signing transactions overlap concurrently while CA-key/bundle/KRL/
  trust mutations keep exclusive `LockTrust` and wait for all in-flight
  signers; after the exclusive commit, old/revoked/deprecated or out-of-window
  keys fail closed before signing. Signer failure/cancel/timeout/DB error rolls
  back and releases the lock with no issued certificate or issued audit event.
  Real-Postgres barrier/ordering/invalid-state/source-guard tests cover all
  issuance entry points; saved local decision microbenchmark logs
  (`/tmp/opencode/t161-perf-baseline.log`,
  `/tmp/opencode/t161-perf-shared.log`; 48 decisions, 8 concurrent, fixed
  31 ms signer) recorded exclusive 0023 runs 24.79/28.42/27.92 req/s vs shared
  0024 runs 73.78/48.78/37.10 req/s (host-load variance; 0 failures; every
  shared run above baseline; supporting only). No wire/API/schema change.
  Historical at-time status: staged acceptance was pending and the baseline was
  NOT met then; T164 official S0→S1→S2 acceptance later PASSED on 2026-12-27 on
  merged `c4d574e` / `contract-v1.5.3` (see T164 below). (2026-12-19 T161)
- [x] **Audit-chain linker decoupling / lock convoy fix (S13-fix-6 / T162)** —
  `wuyuzaddd/ssh-ca-center#182` on `fix/t162-audit-chain-linker`: removed the
  post-commit synchronous linker wait from `Store.WithTx` (mutations and signed
  audit batches now commit durable `chain_seq=0` outbox rows with
  `synchronous_commit=on`/`fsync=on`/`full_page_writes=on` and wake a
  background single-writer linker after commit), decoupled batch ingestion from
  the `audit_chain` head lock via one shared per-batch `append_seq` plus
  `append_pos` wire ordering, moved projection/hashing outside the short
  optimistic-checked head UPDATE/commit critical section, added bounded retry
  and startup drain for crash/backfill recovery in deterministic
  `(append_seq, append_pos, event_id)` order, and made export claims/hot purge
  wait/retry for unlinked rows with existing fail-closed context/storage
  semantics. Tests include deterministic blocked-linker barrier (WithTx/service
  mutation returns before link; durable outbox row then verifies via export),
  commit-then-context-cancel safety, injected linker failure/retry and
  fail-closed export/purge, export/purge unlinked-row waiting, deterministic
  backfill/restart recovery, and concurrent mutation+audit ingest+linker+export
  +purge with `-race -count=5`; regression tests failed on base before the fix.
  Review fixes add bounded backoff under continuous notifications, wait-outside-
  transaction behavior with maxConns=1/2 + context cancellation, periodic
  sweep recovery, pre-0019 schema-0018 wait/claim/purge compatibility, and a
  deterministic two-linker optimistic head-move retry barrier. No new migration
  (0019 already provides `append_seq`/`append_pos`/partial index; current
  latest is `0024` from T161, `0025` reserved), no
  wire/API/export-format/hash change, no durability weakening, and **no
  performance acceptance pass is claimed by T162 itself** — T164 staged-profile
  acceptance was pending at that time and later PASSED for official S0→S1→S2 on
  2026-12-27 on merged `c4d574e` / `contract-v1.5.3` (see T164 below).
  (2026-12-19 T162)
- [x] **Audit/idempotency storage compaction and range export state
  (S13-fix-7 / T163)** — `wuyuzaddd/ssh-ca-center#183` on
  `fix/t163-audit-storage-compaction`: migration `0026_s13_audit_storage_compaction.sql`
  adds compact internal `payload_compact`/`response_compact`/`canonical_compact`
  encodings (raw DEFLATE or raw bytes) with legacy JSONB/bytea fallback and
  idempotent `BackfillAuditStorage`, and `audit_export_ranges` range state so
  publish/fail update one batch/CA range row instead of per-event
  `audit_events` UPDATEs; drops unused `audit_events_batch_idx`; updates
  `ca-admin storage-legacy` / `Migrate` / upgrade-rollback fixture for
  `0018→0026` backfill/conversion/rollback; tightens `scripts/loadtest.sh` PG
  tune (`max_wal_size` staged 2GB→1GB/`min_wal_size` 512MB→256MB, CI
  1GB→768MB/256MB→192MB, explicit `fsync=on`/`full_page_writes=on`/
  `synchronous_commit=on`); updates harness cleanup/transient lists for the
  new range table without changing profiles/sampler/scheduler logic. Wire API,
  Schema, export JSONL/header/manifest/sidecar, chain hashes, offline verifier
  and idempotency semantics are unchanged; mixed-version legacy rows remain
  readable/exportable. Pre-0026 schema reads/claim/mark/purge/export and
  idempotency reads have legacy fallbacks; writes return an explicit
  `ErrAuditStorageMigrationRequired` ("run Migrate") error. Direct public
  Store claim/mark mutations self-wrap transactionally under the audit_export
  advisory lock; decoder bounds/UTF-8/JSON/trailing-data checks, actual
  drop-0026 rollback/re-Migrate and mid-failure backfill resume, schema-0018
  device-batch/idempotency/export, and storage-legacy dry-run/conversion tests
  are covered (first review fixes also added range-mutation atomicity and
  decoder hardening; residual MED-1 fixed linker/BackfillAuditChain legacy
  branches for schema 0019–0024 unlinked rows without 0026 objects,
  verified by schema-0024 unlinked-row/export/purge integration test). Evidence:
  `scripts/agent-test.sh ./...` PASS with isolated temp PG, targeted
  `-race -count=5` PASS, fail-before probe
  `/tmp/opencode/t163-fail-before.log` (2,356 B/event + 2,020 export row
  updates/dead tuples) vs compact 803 B/event + 0 updates; direct 1.6M-event
  `/data` measurement at
  `/data/sshca-loadtest/evidence/t163-direct-1.5m-20261219T115656Z/`
  (`report.json` SHA-256
  `c6a092c84a8082a62300c5adf808d7bb2176c1605cda09e0bc6ecbf4cc4fc230`):
  3.657 GiB Postgres data+WAL <4 GiB with durability on, 1.6M live/1.6M
  linker dead tuples, 0 export row updates; single-round `stage2-50k` harness
  evidence `/data/sshca-loadtest/evidence/stage2-50k-20261219T114344Z/` FAILS
  capacity/latency (CPU saturation/dispatch timeouts) while storage peak
  1.073 GB <4 GiB, cleanup PASS, not S2 acceptance; its `chain_head_seq`
  184,134 rows include CA-originated audit rows and only 36,000 accepted
  device audit events (27,000 measurement + 9,000 warmup), not 184k accepted
  device events. Fail-before probe and direct-load harness were temporary
  non-committed tools (logs/evidence provenance in docs/performance-testing.md). `scripts/upgrade-rollback-smoke.sh`
  fixture/assertions updated for 0026 but Docker Compose build could not run
  locally due module-download proxy timeout; migration SQL covered by Go
  integration/asset tests. Historical at-time status: S2 baseline was NOT met
  then; T164 official S0→S1→S2 acceptance later PASSED on 2026-12-27 on merged
  `c4d574e` / `contract-v1.5.3` (see T164 below). (2026-12-19 T163)
- [x] **S0 latency regression / hotspot diagnosis and fix (S13-fix-10 / T166)**
  — `wuyuzaddd/ssh-ca-center#186` on `fix/t166-s0-latency-regression` (base
  `7753370`): isolated S0 A/B (55b29b7 PASS audit p95 461.27; 7753370 FAIL
  audit p95 662.10/649.85) and temporary pprof/PG-stats diagnostics located
  T162/T163 regressions: DefaultCompression/GC-cleared sync.Pool compact
  encode/decode cost on audit request/linker path, harness Store background
  linker competing with CA, deferred-linker partial-batch/late-commit chain
  split (AUDIT_EXPORT), and stale-stats Seq Scan export range materialization.
  Fixed in `b7f575d`, `85fa8bb`, `fd6f478`, `553fc6a` (BestSpeed + bounded
  writer/reader channel pools + parallel deterministic payload compression,
  harness `OpenWithoutBackgroundLinker`/`OpenHarnessStore` with no linker or
  hint queue and poll-only waits, whole-group linker fetch/trim/drain more
  flag, whole-group hints fetched by PK and sorted by `(append_seq,
  append_pos, event_id)` with bounded partial-index prefix check, requeue on
  failure/conflict, forceFull full ordered drain for startup/sweep/plain
  notify/failure, RETURNING export state, 250ms coalesce, partial index-only
  materialization, fast canonical `PrepareEventPreferred` with backfill still
  on `PrepareEvent`); no wire/Schema/export/hash/idempotency/durability/
  threshold/profile/migration change. Review regression tests committed:
  real linked-history EXPLAIN shared-block/plan test, BestSpeed byte/decode/
  determinism/benchmark tests, hint older-row starvation, failure requeue +
  late lower-seq new hint, preempted commit/notify and reverse notification
  ordering, hinted whole-batch fallback, harness no-linker behavior. Clean-tree
  fail-before probes on base `7753370`
  (`/tmp/opencode/t166/review/base-7753370-testprobe.log`, `229f3b02…`; patch
  `b0a17052…`) and previous `2ee9bdd` (`prev-2ee9bdd-testprobe.log`,
  `76e71bd2…`; patch `099759f8…`); pass-after
  `pass-after-553fc6a.log` (`9ffcbc62…`); full isolated temp-PG
  `scripts/agent-test.sh ./...` PASS (`agent-test.log`, `128456f2…`, 0 skips);
  verbose Postgres 127 PASS/0 SKIP/0 FAIL (`postgres-verbose.log`,
  `2129b162…`); race `-count=5` postgres targeted/audit/loadtest + E2E race
  PASS (`race.log`, `d513e8b0…`); go vet and contract-v1.5.2 pin PASS. Final
  committed-HEAD isolated S0 PASS on `553fc6a`:
  `/data/sshca-loadtest/evidence/t166-review-final-stage0-5k-20261220T060314Z`
  (`report.json` `f2ccf08c…`, summary `df13d3de…`, archive `f47480ad…`;
  interactive p50/p95/p99 13.10/105.83/205.05 ms, audit p95/p99
  497.70/661.17 ms, 249.97 req/s, 1,250 events/s, 187,500 accepted unique,
  export verified 751 files, ETag 100%, warmup 7,500/7,500 legal 0 failed,
  measurement 0 failed/5xx, storage 945,938,397 B <5 GiB, cleanup PASS).
  CI compose-smoke follow-up: fixed the async-linker snapshot/export race in
  `scripts/upgrade-rollback-smoke.sh` with a bounded 30 s wait for
  `audit_events WHERE chain_seq = 0` to drain after each schema-0026 pre/post
  certificate request (clear timeout error; pre-0018 fixture restore needs no
  wait), updated `deploy/compose/assets_test.go` and deployment/Compose docs;
  local full compose-smoke PASS log
  `/tmp/opencode/t166/review/compose-smoke-local.log` (`20744955…`). Kept
  `defaultAuditLinkWindow = 250ms`: S0 on unchanged code `553fc6a` passed with
  PG 3.62/4 CPU and storage 945.9 MB; lowering to 25–50 ms multiplies link
  commits/fsync/lock/WAL cycles without shortening the async 202 path, and the
  bounded wait now covers smoke freshness; no threshold/profile changes and
  only smoke script/assets/docs changed after `553fc6a`. Historical at-time
  note: T164 staged rerun was then pending; T164 official S0→S1→S2 acceptance
  later PASSED on 2026-12-27 on merged `c4d574e` / `contract-v1.5.3`; S3 is
  unrun and S3/S4 are not claimed. (2026-12-20 T166)
- [x] **Contract-v1.5.3 harness alignment and S2 checkpoint/audit-tail
  diagnosis (S13-fix-13 / T169)** — aligned CA profiles/container/paths/PG
  tune to contract-v1.5.3 without changing thresholds/load params/durability/
  wire: `internal/loadtest/profile.go` exact PG RSS 3.5 GiB (3,758,096,384 B),
  staged/full PG data+WAL ≤6 GiB, temp ≤1 GiB, local peak ≤7 GiB, free ≥2 GiB,
  CI ≤2 GiB/≤0.5 GiB and smoke ≤0.5 GiB unchanged; `resources.go` reference
  environment 16 vCPU/16384 MiB/no swap; `scripts/loadtest.sh` Postgres
  `--memory=3328m --memory-swap=3328m` (3.25 GiB cap = 256 MiB margin below
  unchanged 3.5 GiB budget; 4-CPU quota/cpuset kept; first VM diagnostic with
  3584m measured cgroup memory.current 3,758,264,320 B > 3,758,096,384 B by
  167,936 B), staged `max_wal_size=2GB`/`min_wal_size=256MB` (smoke/CI
  unchanged) with durability
  flags explicit. New `scripts/loadtest_storage.py` validates local paths
  before directory creation (ext2/ext3/ext4 + zfs allowed incl. VM
  `SSHCA_LOADTEST_LOCAL_ROOT=/home/wyz/trial` and existing writable legacy `/data`; `/var/tmp`,
  NAS/SMB/network/tmpfs/overlay/fuse, missing/unwritable and symlink-to-
  forbidden rejected fail-closed; explicit off-reference local paths accepted
  with note; CI behavior unchanged), records resolved paths/fstype/free/IO
  probe in `storage-environment.json`, and report schema-1.1 additive
  `storage_environment` (strict schema_version/mode/path/filesystem/free-byte/
  probe validation fails closed; reference/local roots off_reference=false;
  probe/metadata-write failures clean newly created default dirs only, CI
  probe errors record probe_file_removed=false; explicit child symlinks
  rejected recursively; notes read failures propagate). Off-reference notes
  flow through `report.notes` finalize. Added
  `TestIntegrationT169CheckpointAuditTailDedupClassification` covering
  `FindExistingAuditEvents`/`IngestBatch` dedup (hot + tombstone + fresh IDs,
  500-ID/500-event batches) under concurrent CHECKPOINT/dirty-buffer load with
  bounded <5s contexts over repeated rounds; production query/index/migrations
  unchanged (no 0027). Script/storage tests wired into `scripts/agent-test.sh`
  and `.github/workflows/policy-ci.yml`. Docs/AGENTS/TODO/deployment/runbook
  updated to active v1.5.3 budgets/path rules with historical T160/T166 labels
  preserved. T164 VM trial S2 static log analysis recorded (33 WAL checkpoints
  ~41 s apart ~540 MB distance; round-3 timeout at 08:44:49 inside checkpoint
  08:44:34–08:45:09 write=34.830s; storage/RSS peaks). First T169 VM diagnostic
  (`stage2-50k --rounds 1` on `e54f085`, host evidence
  `/data/sshca-loadtest/evidence/t169-vm-diag-stage2-50k-20261220T113944Z`,
  hashes verified) passed latency/throughput/audit zero-loss/export 7,201
  files/ETag/cleanup/storage 6,104,800,469 B PG + 6,114,056,495 B total/5 WAL
  checkpoints (~1.097 GB, 75–222 s write) with 0 audit timeout/loss, failing
  **only** Postgres cgroup memory.current boundary (3,758,264,320 B vs
  3,758,096,384 B, +167,936 B). Container cap lowered to 3328m/3328m (3.25 GiB)
  under unchanged 3.5 GiB budget. Second T169 non-official
  `stage2-50k --rounds 1` VM diagnostic on `804b192` host evidence
  `/data/sshca-loadtest/evidence/t169-vm-diag2-stage2-50k-20261220T120016Z/`
  (16-file SHA256SUMS verified; `report.json` `1e7a5e717d87646a08c47a116266f7ffea4a277b0eab02330ff8b9c118c5747b`)
  **PASS all assertions**: 299,999 requests/0 failed/5xx, interactive
  p50/p95/p99 3.73/15.17/24.41 ms, audit 35.72/54.01/72.57 ms, 999.997 req/s,
  audit 5,000 events/s, sent=accepted 1,800,000 zero errors/loss, export
  7,201 files verified, cleanup PASS; PG peak 3,489,697,792 B < 3,758,096,384 B
  (3328m cap +36,864 B slack, ~256 MiB headroom), PG data+WAL 6,096,469,205 B
  < 6,442,450,944 B (pg_wal 2,147,500,032 B + base 3,947,967,044 B, headroom
  ~330 MiB), total 6,105,725,207 B < 7,516,192,768 B; 5 WAL checkpoints
  ~1.09 GB distance/75–209 s write, zero audit timeout/loss; fresh 500-UUID
  `FindExistingAuditEvents` plan Index Only Scan `audit_events_pkey` rows=0
  heap fetches=0 median 5.032 ms/max 8.168 ms. Still single-round non-official
  diagnostics taken before T171: T171 later confirmed the stale cached generic
  `Seq Scan on audit_events` plan as the `FindExistingAuditEvents` timeout
  root cause and fixed it; R3's separate ~7 s global stall remains a separate
  environment event. **T164 official** (https://github.com/wuyuzaddd/ssh-ca-center/issues/184)
  S0→S1→S2 3-round rerun/stage report was the sole acceptance gate and later
  PASSED on 2026-12-27 on merged `c4d574e` / `contract-v1.5.3` (see T164
  below); S3 was not run and S3/S4 are not claimed passed. Fail-before/pass-after and
  full/race/pin verification logs recorded in T169 handoff. Local verification
  PASS: fresh full `scripts/agent-test.sh -count=1 ./...` with
  `SSHCA_TEST_DATABASE_URL` (all packages, zero cached, 10 storage + 7 script
  Python tests), Postgres verbose 198 PASS/0 SKIP/0 FAIL, targeted new R3
  integration `-race -count=3` PASS with completed checkpoints overlapping,
  `-race -count=5 ./internal/loadtest/...` PASS, bash -n/py_compile PASS,
  contract-v1.5.3 pin PASS; logs under `/tmp/opencode/T169-logs/`.
  Fail-before on clean base `a91f970`: final 10-test storage suite failed 10/10
  errors missing helper, 7-test script suite failed 4 expected config/wiring
  assertions, profile tests failed old 3 GiB RSS/4 GiB/5 GiB budgets,
  `--memory=3g` and 1GB staged WAL; R3 integration diagnostic passes on base
  too because query is unchanged (honest, not claimed as a fail-before
  regression). (2026-12-20 T169)
- [x] **Audit lookup plan-cache fix (S13-fix-15 / T171)** —
  `wuyuzaddd/ssh-ca-center#191` on `fix/t171-audit-plan-cache`. Confirmed
  root cause: `FindExistingAuditEvents` used pgx's default cached named
  prepared statement; after 5 custom executions PostgreSQL
  `plan_cache_mode=auto` cached a generic `Seq Scan on audit_events` built
  from empty/small-table round-start `TRUNCATE` + `VACUUM ANALYZE` stats and
  kept it as the table grew to ~1.5M rows/~3 GiB, so one pooled connection
  scanned the full table per audit batch while others used
  `Index Only Scan using audit_events_pkey`. Local `sshca-pg` repro (300k
  rows, empty-table prepared statement warmup) measured Seq Scan 1,589.5 ms;
  T164 R2/R3 audit timeouts attributed to this path, T171 3-round monitor
  isolated sustained slow lookups to PID472 (R2 max 4.954 s) and PID496 (R3
  max 4.741 s). Fix: execute `FindExistingAuditEvents` per call with
  `pgx.QueryExecModeDescribeExec` (unnamed statement, no cached target
  statement, fresh custom plan with actual 500 UUIDs, one extra round trip);
  SQL/UNION tombstone branch/map classification/error wrapping/context
  cancellation semantics unchanged; no schema/migration/index/wire/API/
  threshold/durability/T169 budget changes. New
  `internal/store/postgres/t171_audit_plan_cache_integration_test.go`:
  `TestIntegrationT171AuditPlanCacheNoCachedStatement` fails before on base
  `2d3e70b` (1 cached target statement in `pg_prepared_statements` after
  6x500 fresh lookups at max_conns=1) and passes after (0) with
  uppercase/lowercase/fresh/malformed/cancel checks;
  `TestIntegrationT171AuditPlanCacheSemanticsMaxConns64` verifies
  classification, exact `ErrAuditEventConflict` and fresh ingest. Docs
  (`docs/performance-testing.md`, AGENTS, CA-SERVICE, TODO) record root
  cause/fix/evidence; pre-fix `auto_explain` VM confirmation recorded
  (`t171-ae-aborted-stage2-50k-20261227T055404Z`, log SHA `d4f21ea0...`:
  PID152 stale Seq Scan max 3,727 ms, cancel 06:09:31.971, 500-event batch
  loss; also exposed linker full-sweep/idempotency stale plans tracked as T172
  `wuyuzaddd/ssh-ca-center#192`); local logs under `/tmp/opencode/T171-logs/`.
  T172 systemic stale-plan fix merged (PR
  https://github.com/wuyuzaddd/ssh-cert-authority/pull/21 commit `c4d574e`)
  after mandatory fixed-code 3-round VM diagnostic PASS; T164 official
  S0→S1→S2 PASS on `c4d574e`/`contract-v1.5.3` recorded below. T171 PR
  https://github.com/wuyuzaddd/ssh-cert-authority/pull/20 merged as `bb887e0`;
  final `integration/s13` `687b19d` includes T171/T172 and T164 docs PR
  https://github.com/wuyuzaddd/ssh-cert-authority/pull/22; T156 closeout
  verification/handoff and CI/PR disposition tracked in local
  `.scratch/s13-handoff.md` and
  https://github.com/wuyuzaddd/ssh-ca-center/issues/175 (not committed).
  (2026-12-27 T171)
- [x] **Pooled session custom-plan fix (S13-fix-16 / T172)** —
  `wuyuzaddd/ssh-ca-center#192` on `fix/t172-custom-plan-cache`, base
  `integration/s13` `bb887e0` (T171 merged). Pre-fix `auto_explain` VM
  diagnostic (`t171-ae-aborted-stage2-50k-20261227T055404Z`, log SHA
  `d4f21ea0...`) exposed additional stale generic Seq Scans beyond T171's
  target: PID 479 `pendingAuditLinkFetchQuery` (543 samples, max 6,698.4 ms,
  1,588,462 rows removed despite partial index `audit_events_unlinked_idx`)
  and PID 477 `idempotency_keys` lookup (216.448 ms, 103,989 rows removed
  despite PK `(scope, idempotency_key)`). Root cause is pgx default cached
  named prepared statements + PG `plan_cache_mode=auto` generic-plan
  promotion built on empty/small round-start tables then stale as tables grow
  without re-ANALYZE. Fix: `openStore` sets
  `RuntimeParams["plan_cache_mode"]="force_custom_plan"` for all pooled
  sessions (`Open`, `OpenWithMaxConns`, `OpenWithoutBackgroundLinker`), keeping
  pgx named statement cache (no extra round trip) and T171
  `pgx.QueryExecModeDescribeExec`; no SQL/schema/migration/index/wire/API/
  contract/threshold/durability/T169 budget changes, `cmd/ca-admin` pools out
  of scope. Local probe log `/tmp/opencode/T172-logs/local-plan-mode-probe.log`
  (SHA `69d8668d...`): default `generic=1 custom=5` lookup 145.6 ms vs
  force_custom_plan `generic=0 custom=6` 2.75 ms. New
  `internal/store/postgres/t172_custom_plan_integration_test.go`:
  `TestIntegrationT172PooledSessionForceCustomPlan` (isolated
  `openStore(...,1,false)`, scratch pending/idempotency/request tables,
  autovacuum off, empty `VACUUM ANALYZE` + 6 calls -> `generic_plans=0
  custom_plans>=6`, 60k grown rows without ANALYZE -> `EXPLAIN FORMAT JSON
  EXECUTE` partial/PK index with no Seq Scan, cleanup verified) and
  `TestIntegrationT172PublicOpenPathsPlanCacheMode` (`SHOW plan_cache_mode =
  force_custom_plan` via all three public open paths). Fail-before on base
  `bb887e0`: `generic_plans=1 custom_plans=5` and `SHOW plan_cache_mode=auto`
  (`/tmp/opencode/T172-logs/fail-before-base-bb887e0.log`); pass-after and
  full/race/verbose Postgres/loadtest/script/vet/gofmt/pin logs under
  `/tmp/opencode/T172-logs/` (not committed). Docs updated
  (`docs/performance-testing.md`, `AGENTS.md`, `CA-SERVICE.md`).
  Mandatory quiet-VM 3-round `stage2-50k` diagnostic PASS recorded (non-official)
  on unmerged branch `c404bc8` / `bb887e0` / `contract-v1.5.3`:
  `/data/sshca-loadtest/evidence/t172-vmdiag-stage2-50k-20261227T071654Z/`
  (report SHA `9bf09b2dcc7cdd4a5d62a2a3208a4208265c75c4cf7c5bd8107329476f98a98c`,
  3/3 rounds passed, 1.8M events accepted/exported, zero timeouts/loss,
  interactive p95/p99 max 21.3/57.7 ms, audit p95/p99 max 64.1/174.0 ms,
  PG CPU 3.24/3.46/3.78 of 4.0 cores, PG peak RSS 3,489,660,928-3,489,665,024 B,
  storage 6,088,080,597-6,093,937,877 B, ETag/cleanup PASS, targeted plans
  `Index Only Scan audit_events_pkey` / `Index Scan audit_events_unlinked_idx`
  / `Index Scan idempotency_keys_pkey` with `generic=0 custom=7` in all 3
  rounds). Merged PR https://github.com/wuyuzaddd/ssh-cert-authority/pull/21
  as `c4d574ef35032c70848f4f704534f277854a0210`; T164 official
  S0→S1→S2 PASS recorded below. Final `integration/s13` `687b19d` includes
  T171 PR https://github.com/wuyuzaddd/ssh-cert-authority/pull/20 (merge
  `bb887e0`), T172 PR https://github.com/wuyuzaddd/ssh-cert-authority/pull/21
  and T164 docs PR https://github.com/wuyuzaddd/ssh-cert-authority/pull/22;
  T156 closeout verification/handoff and CI/PR disposition tracked in local
  `.scratch/s13-handoff.md` and
  https://github.com/wuyuzaddd/ssh-ca-center/issues/175 (not committed).
  (2026-12-27 T172)
- [x] **Official staged performance acceptance (S13-fix-8 / T164)** —
  `wuyuzaddd/ssh-ca-center#184` on merged CA
  `c4d574ef35032c70848f4f704534f277854a0210` / `contract-v1.5.3` (T169
  budgets/durability unchanged), strict S0→S1→S2 same HEAD, quiet VM
  16 vCPU/16 GiB/no-swap/ext4. Host compact evidence
  `/data/sshca-loadtest/evidence/t164-official-stage{0-5k,1-20k,2-50k}-20261227T080211Z/`
  (SHA256SUMS verified; VM full WORM remains
  `/home/wyz/trial/evidence/t164-official-*-20261227T080211Z/`): S0 PASS
  report SHA `82894a17...`; S1 PASS report SHA `d3951ece...`; S2 PASS 3/3
  rounds report SHA `757a480d439adfbf0ded07d2ff2d436be9b9cf14ad615677a52b9bf3e52a80b0`,
  summary `68d5b6aa...`: requests 299,998/299,998/299,997 legal,
  throughput 999.993/999.993/999.990 req/s, audit 5000/s, 1.8M events
  accepted/exported per round zero timeout/loss/duplicate/error,
  `export_verified=true`, chain head 1,980,000; interactive p95/p99
  14.549/24.212, 15.954/26.381, 13.257/21.483 ms; audit p95/p99
  53.675/72.682, 55.987/88.990, 48.977/77.460 ms; ETag 82800/82800 304 +
  49200/49200 200; PG RSS 3,489,640,448-3,489,660,928 B < 3,758,096,384 B,
  PG CPU 2.91/3.27/2.95 of 4.0; storage 6,092,086,485-6,095,846,613 B <
  6,442,450,944 B, total 6,101,686,439-6,123,606,551 B < 7,516,192,768 B;
  cleanup PASS; earlier 2026-12-27 pre-fix S2 FAIL (T171/T172 causes + htop
  external stall) retained in issue/docs. S3 100k not run pending explicit
  user confirmation; S4 200k non-blocking; manual gates not executed; macOS
  CI deferred; Android S14 not started; Emergency CA is optional product v1.1
  scope (not a contract version/no endpoints). T156 final closeout
  verification/handoff and CI/PR-merge disposition are tracked in local
  `.scratch/s13-handoff.md` and
  https://github.com/wuyuzaddd/ssh-ca-center/issues/175 (do not claim a future
  T156 branch CI run). (2026-12-27 T164)
- [x] **Approvals pending conditional semantics** — resolved by the T154
  contract docs-only erratum to `docs/performance-baseline.md` §2.1/§3/§4:
  `GET /v1/approvals/pending` returns a 200 snapshot and does not define
  `ETag`/`If-None-Match`/304; no wire/API change was made.
- [ ] **Reverse-proxy mTLS** — revocation requires a peer certificate and
      `cmd/ca-service` verifies it directly. If TLS terminates at a trusted
      reverse proxy, the proxy must forward the verified client certificate and
      the service must validate it; do not trust a bare header.
- [ ] **Revocation notification to GUI peers** — v1 uses polling, so S2 records
      the revocation and the affected serials but does not push a message to the
      Subject's other GUI devices. S5 must surface revoked/pending state; later
      push (WebSocket/SSE) is already in the contract repository TODO.
- [x] **S6 consume `pending_revocations`** — S6 assigns every unassigned
      revocation to the next `krl_version` in the KRL generation transaction and
      emits a cumulative unsigned KRL containing all rows `krl_version <= N`.
      Historical rows are never dropped from later KRLs. (T55)
- [x] **S12 populate `break_glass_cache`** — T133 added `entitlement_id`
      linkage and entitlement-revocation clearing; T134 populates cache rows
      atomically on real `BREAK_GLASS_CACHE` issuance/renewal and verifies KRL
      queue/revocation integration (expired serials not queued). (2026-12-16 T134)
- [ ] **Device CA key management** — `internal/deviceca.Load` reads a PEM key
      from disk. Move the device CA key to an HSM/KMS and add rotation/CRL or
      OCSP strategy; the current revocation check is a database lookup during
      the TLS handshake.
- [ ] **Contract type sourcing in CI** — device DTOs come from
      `sshca.local/contract` via a local `replace`. CI must check out the contract
      repo at `../sshCA-center/models/go` or switch to a pinned module version;
      add a regeneration/diff gate as described in
      `sshCA-center/docs/CONTRACT-VERSION.md`.
- [ ] **Idempotency cleanup includes device keys** — S2 reuses the S1
      `idempotency_keys` table for enrolment/revocation; the S1 cleanup job must
      cover these scopes too.

## S4 follow-ups

- [x] **Wire signer into startup (S5)** — `cmd/ca-service` calls
      `signer.Open` and `signer.NewIssuer` at startup and refuses to start when
      the signer configuration is invalid. (2026-12-10 S5)
- [x] **Live KMS integration tests** — OpenBao Transit and GCP KMS have opt-in
      live tests (`SSHCA_TEST_OPENBAO_*`, `SSHCA_TEST_GCP_KMS_KEY_NAME`) in
      addition to the protocol-level unit tests; CI still skips them unless the
      environment is supplied. (2026-12-12 T52)
- [ ] **PKCS#11 backend** — not exposed as a `signer.Backend` value today; an
      unknown `"pkcs11"` value fails closed. Implement the backend and its
      configuration together in a later session.
- [x] **OpenBao ECDSA Transit signing** — the ECDSA path now sends the raw
      message with `hash_algorithm=sha2-256` (no `prehashed`), so Transit hashes
      it once before signing and SSH ECDSA verifies over SHA-256(data). The
      opt-in live test round-trips both ed25519 and ECDSA P-256 keys. (2026-12-12
      T54)
- [ ] **OpenBao key refresh** — the OpenBao signer caches the latest key version
      at startup. Define restart or hot-refresh behaviour before CA key rotation
      automation (S6) is enabled.
- [ ] **Production signer-key swap during CA key rotation** — T151's compose
      drill covers the trust-metadata lifecycle (ACTIVE/DEPRECATED/REVOKED,
      monotonic bundle versions, grace/TTL floor, rollback, KRL safety and
      Target trust contraction) through `ca-admin` and HTTP bundle/KRL, plus a
      manual/operator two-key mock OpenBao signer switch (CA recreated with
      `SSHCA_COMPOSE_SIGNER_KEY_ID`/`SSHCA_COMPOSE_OPENBAO_KEY_NAME`, old
      DEPRECATED/REVOKED signer fail-closed, new ACTIVE signer issuance). It
      does not automate production KMS/HSM key creation/rotation or live
      multi-key signing overlap; that remains a KMS/HSM operations follow-up
      outside the frozen wire contract and T151 scope. Client bundle-watermark
      convergence stays an operator Target-trust check because the frozen
      contract has no client-report API.
- [ ] **BreakGlass entitlement enforcement** — the issuer enforces TTL, single
      principal and no-forwarding, but entitlement validity/approval belongs to
      S5/S12 and is not checked in S4.

## S5 follow-ups

- [x] **LocalGrant / auto-sign verification** — T11 verifies the signed
      `local_grant` scope (device, process identity, target, principal, public
      key fingerprint), lifetime and device signature before allowing a
      `required_approvals=0` request to auto-sign. A policy `auto_sign_allowed`
      alone is not sufficient; invalid/missing grants fail closed and are
      audited with `Grant_ID`/`Local_Grant_Status`. Certificate TTL is still
      clamped by policy.
- [ ] **Attestation persistence and verification** — S5 validates public keys
      and records the response, but does not persist the optional
      `attestation` payload or its verification result. Pending approvals
      currently always surface `ATTESTATION_MISSING`. S7 should persist it and
      verify the signer/nonce/payload hash before clearing the risk flag.
- [x] **Approver assertion verification** — T10 registers the enrolment
      CSR's PKIX public key with the device and requires a device signature
      over `request_id + expected_revision + decision` on every approval
      decision. The approver account, Subject, device and auth method come from
      the authenticated token/device record; `authenticated_at` is checked for
      freshness. See `internal/approvalassert`.
- [ ] **Approver token federation** — `cmd/ca-service` verifies the internal
      HMAC approver token as a local/dev implementation. Production must
      federate the `approverToken` from the IdP/Windows Hello flow and validate
      `amr`/`auth_time` there.
- [x] **Approval fallback policy** — policy `approver_routing.fallback_after_seconds`
      and `fallback_enabled` drive the fallback window; T12/T20 wire the kill
      switch, owner fallback and pending visibility.
- [ ] **Second-approver routing** — for `required_approvals=2`, S5 allows a
      different-Subject GUI to decide so the two-person rule can be met. The
      approval inbox still lists by the request Subject, and the contract has no
      explicit second-approver routing field. Define policy/CMDB routing before
      production.
- [x] **Filtered-inbox pagination** — the pending list scans raw candidates in
      pages, advances the cursor by raw candidate position, and probes the batch
      boundary so heavily filtered inboxes do not skip eligible items (T31).
- [x] **410 Gone retention** — S5 keeps `EXPIRED` requests queryable through
      a configurable retention window, then the cleanup worker sets a purge
      tombstone so polling returns `410 REQUEST_EXPIRED`; unknown ids stay 404.
- [x] **BreakGlass entitlement enforcement** — T134 wires entitlement
      validation/precedence, Subject/Target/TTL/window constraints, direct
      issuance bypass and cache-row persistence into the S5 create path. (2026-12-16 T134)
- [ ] **Post-sign crash recovery** — the decision transaction commits
      `APPROVED` before signing; a crash between the two leaves a request stuck
      in `APPROVED`. Add a reconciliation worker that retries or fails stale
      approved requests with the same stable failure codes.
- [x] **T20 AC8 routing-denial audit event** — create-time routing denials are
      persisted as `DENIED`. Decide-time routing/eligibility rejections emit
      exactly one `APPROVAL_ROUTING_DENIED` audit event (contract v1.2.0) with
      the authenticated `Approver_UUID`/`Approver_Account`/
      `Approver_Device_UUID`/`Approval_Method`, server `AttemptedAt` and stable
      `Routing_Denial_Reason=APPROVER_ROUTING_DENIED`; the request stays
      `PENDING` and no approval row/`APPROVAL_DENIED` is written. Single-request
      detail keeps the structured log (prose `reason`) without an event, and
      the bulk pending endpoint stays silent so listing cannot grow the hash
      chain per row or enumerate requests. Contract work:
      https://github.com/wuyuzaddd/ssh-ca-center/issues/33 (T28); CA
      implementation:
      https://github.com/wuyuzaddd/ssh-ca-center/issues/34 (T29).

## Test-only compatibility note

The legacy `sign_certd_test.go` fixtures use 768-bit RSA keys and `ssh-rsa`
(SHA-1) certificates. Modern Go/x/crypto rejects them, so `TestValidateCert`
now generates a fresh certificate and `TestSaveForeverCertDisallowed` moves the
fixture expiry forward in memory. No production behaviour was changed.
