# CA load harness and performance acceptance runbook (S13 / T154)

This runbook covers the repeatable CA load harness delivered by
`wuyuzaddd/ssh-ca-center#173` (T154 / S13-9). The normative thresholds,
reference environment, fixed workload profile, measurement method and storage
budgets are owned by the contract repository's
[`docs/performance-baseline.md`](https://github.com/wuyuzaddd/ssh-ca-center/blob/main/docs/performance-baseline.md)
at `contract-v1.5.3`, which defines staged S0–S4 profiles (current target S2 =
50,000 devices; CI profile 50k/batch 500), the T167 VMware Linux VM reference
environment (16 vCPU/16 GiB/no-swap/local ext4 ≥20 GiB), Postgres 3.5 GiB RSS
and staged 6/7 GiB storage budgets; legacy `/data` ZFS is only a compatibility
environment under those same 6/7 GiB budgets and never relaxes thresholds.
T169 (`wuyuzaddd/ssh-ca-center#189`) aligned the CA harness and this runbook
with that baseline: component budgets Postgres 4 CPU/3.5 GiB RSS (3,758,096,384
B), CA 4 CPU/1.5 GiB, mocks 1 CPU/0.5 GiB, harness 2 CPU/1.5 GiB, OS/headroom 5
CPU/9.0 GiB; staged S0–S4/full Postgres data+WAL ≤6 GiB (6,442,450,944 B),
temp ≤1 GiB, local total peak ≤7 GiB (7,516,192,768 B), end reserve ≥2 GiB;
CI 50k profile Postgres ≤2 GiB/temp ≤0.5 GiB; PR smoke local peak ≤0.5 GiB.
Fixed thresholds, load parameters, warmup/duration/rounds, batch sizes and
durability (`fsync=on`, `full_page_writes=on`, `synchronous_commit=on`) are
unchanged. Deterministic local path handling (`scripts/loadtest_storage.py`),
start-of-run free-space/IO-probe metadata, the 3.25 GiB/no-swap Postgres
container cap inside the unchanged 3.5 GiB RSS budget, staged
`max_wal_size=2GB`/`min_wal_size=256MB` and the
checkpoint/audit-tail regression diagnostics are implemented in T169; they were
fix scope for the T164 official acceptance rerun (subsequently PASSED on
2026-12-27 on merged `c4d574e` / `contract-v1.5.3`; see T164 section below),
not a capacity pass on their own.
T171 (`wuyuzaddd/ssh-ca-center#191`) fixes the `FindExistingAuditEvents`
query-plan cache bug behind the T164 R2/R3 audit timeouts by executing that
lookup with a fresh per-call custom plan (`pgx.QueryExecModeDescribeExec`);
pre-fix `auto_explain` VM evidence confirmed the stale generic Seq Scan and
also exposed stale generic plans on the audit-linker full sweep and
idempotency lookup tracked by T172 (`wuyuzaddd/ssh-ca-center#192`). T172 sets
`plan_cache_mode=force_custom_plan` on every `openStore` pooled session so all
cached named prepared statements keep custom planning on current table state
(see the T172 section below). Fixed-code VM validation for T171+T172 (including
targeted three-query plan capture) PASSED on 2026-12-27 and is recorded
non-officially below; the T164 `wuyuzaddd/ssh-ca-center#184` official
S0→S1→S2 rerun/stage report ALSO PASSED on 2026-12-27 on merged `c4d574e` /
`contract-v1.5.3` (see the T164 official section below). T160 (`wuyuzaddd/ssh-ca-center#180`) aligned the harness profile table with
the then-current contract-v1.5.2 staged S0–S4 profiles (`stage0-5k`, `stage1-20k`,
`stage2-50k`, `stage3-100k`), the 50k/batch-500 `ci` profile, PR `smoke` and
the legacy 200k `full` stretch. The measurement-correctness fixes in T160
(anchored ≥1s rolling CPU windows, measurement-window-only component budgets
with phase-separated warmup/export/cleanup reporting, decoupled storage
sampling, bounded open-loop dispatch slots with explicit `dispatch_timeout`
instead of silent `scheduler_queue_full` drops, endpoint×phase×error-class
aggregation, and measurement-only audit integrity with separate warmup
accounting) remain implemented in the current harness. Report
`BaselineContract: contract-v1.5.3` records the active contract version pin
(synced by T168), not a capacity-pass claim; **T164 official staged
acceptance PASSED on 2026-12-27** on merged
`c4d574ef35032c70848f4f704534f277854a0210` / `contract-v1.5.3` (S0 5k, S1 20k,
S2 50k 3/3 rounds; see the T164 official section below). Earlier 2026-12-20
VM trials and the first 2026-12-27 official S2 attempt failed (stale audit
plan timeout and external VM console/htop interference) and are retained as
historical diagnostics; T171/T172 fixed the query-plan cache defects before
the passing rerun. S3 100k has not been run and requires explicit user
confirmation after S2; S4 200k remains a non-blocking stretch; manual gates
remain not executed; macOS CI is deferred/manual and not claimed green; Android
S14 not started; Emergency CA is optional product v1.1 scope (not a contract
version/no endpoints). T156 final closeout verification/handoff and CI/PR-merge
disposition are recorded in local `.scratch/s13-handoff.md` and
https://github.com/wuyuzaddd/ssh-ca-center/issues/175 (do not claim a future
T156 branch CI run). The harness does not relax thresholds or change the frozen wire
contract.

## Components

- `cmd/ca-loadtest` + `internal/loadtest` — external HTTP/mTLS harness:
  deterministic dataset seeding per fixed profile (5k/20k/50k/100k/200k/1k;
  bulk Postgres COPY, streaming, no dump files), pre-seeded pending-approval
  and status-poll pools, open-loop mixed workload at the fixed profile rate
  with per-endpoint bounded dispatch slots sized for
  `ceil(rate * MaxRequestTimeout) + headroom` (exhausted capacity is an
  explicit `dispatch_timeout` failure, never a silent queue drop),
  device-signed audit batch uploads (batch size from the profile, ≤500;
  ledger add at send-time so never-sent dispatch-dropped batches reconcile
  separately from sent-unaccepted batches), controlled mid-measurement bundle
  ETag change with 200→304 verification through the external `ca-admin` CLI
  process (never an in-process domain call), process/cgroup sampling with
  CPU/RSS counters anchored to their read instant, ≥1 s rolling CPU windows,
  measurement-window-only component budgets, decoupled storage probe and
  warmup/post_window/export_verify/cleanup phase reporting, fail-closed
  sampling errors, endpoint×phase×error-class failure aggregation with bounded
  per-endpoint+phase samples, streamed WORM export verification (reusing
  `worm.VerifyDirectoryFromWithKeys` for sidecars/manifest/chain/batch
  signatures plus exact measurement sent-event/batch membership while warmup
  and post-window accounting is reported separately), per-round transient-state
  cleanup/vacuum/checkpoint and local staging removal, deterministic per-round
  archive manifests, and machine-readable `report.json` output.
- `scripts/loadtest.sh` — runbook entrypoint. It validates the contract pin,
  builds the CA binaries, starts an ephemeral local-disk Postgres container
  (`--memory=3328m --memory-swap=3328m`, a 3.25 GiB container cap with 256 MiB
  margin below the unchanged 3.5 GiB contract RSS budget, 4 CPU quota) and the
  T148-compatible
  dev services (`ca-dev-init` runtime secrets/certs, `ca-mock-openbao`,
  `ca-mock-idp`, `deploy/compose/policy.yaml`), migrates and imports the mock CA
  public key with `ca-admin`, starts the real `ca-service` process over TLS,
  runs the harness with `--admin-bin` and per-round log archiving, archives
  per-round evidence, and cleans up containers/processes/local state on
  success, failure and interrupt. Before creating per-run directories it calls
  `scripts/loadtest_storage.py` to apply the contract §1.2 local path matrix:
  allowed local filesystems are ext2/ext3/ext4 (VM reference local ext4 root,
  e.g. `SSHCA_LOADTEST_LOCAL_ROOT=/home/<user>/trial`) and legacy local ZFS
  (`/data/sshca-loadtest` default or explicit `/data/...`); the legacy default
  root `/data/sshca-loadtest` itself must already exist and be writable on
  local ZFS (the helper does not create the root; create it or set
  `SSHCA_LOADTEST_LOCAL_ROOT` to an existing allowed local root). `/var/tmp`
  (including symlinks resolving into it), NAS/SMB/network, tmpfs/overlay/fuse
  or other non-allowed filesystems, missing/unwritable roots/targets and
  symlinks to forbidden paths fail closed before directories are created with a
  clear error. Non-CI default root resolution fails closed with an instruction
  to create the root or set `SSHCA_LOADTEST_LOCAL_ROOT`; it never silently
  falls back to `/var/tmp`, `/tmp`, a NAS mount or another filesystem. Local
  runs create work
  under `<root>/work/<profile>.XXXXXX` and evidence (report.json,
  `storage-environment.json`, summary.txt, WORM exports, original logs) under
  `<root>/evidence/<profile>-<stamp>`. Explicit `--workdir`/`--evidence-dir`
  paths must exist, obey the same local allow/deny matrix, and are accepted
  when they are on a different allowed local filesystem/device than the
  reference local root (e.g. VM ext4 root vs legacy `/data` ZFS) while a clear
  off-reference note is written to `report.notes` and metadata; same-root
  paths produce no warning. CI runs (`GITHUB_ACTIONS=true`/`CI`) keep the
  existing runner temp/workspace behavior with no local filesystem validation
  and evidence under `loadtest-evidence/` unless `--evidence-dir` is given.
  The helper writes `$EVID/storage-environment.json` (resolved local
  root/workdir/evidence-dir, filesystem types/devices, free bytes at start,
  lightweight cleaned-up 4 KiB fsync p50/p95 + 64 MiB sequential write/fdatasync
  probe, off-reference notes) and the harness adds it to `report.json` as the
  additive schema-1.1 `storage_environment` field. The script reuses the T147
  `ca-admin` bootstrap/CLI path, the T148 `ca-dev-init`/mock service binaries
  and `deploy/compose/policy.yaml`; it runs the CA/mocks as local binaries
  (not Compose) so the fixed component budgets apply on the 16 vCPU/16 GiB VM
  reference or an adequately sized local host and in CI. The harness still
  drives the real CA over external HTTPS + mTLS and invokes `ca-admin` as an
  external process for the controlled bundle change.
- `.github/workflows/load-harness.yml` — shared reusable workflow used by the
  smoke and CI-scale callers; it records runner hardware into the evidence
  directory as well as the machine-readable report.
- `.github/workflows/load-smoke.yml` — PR CI lightweight smoke (`smoke` profile)
  on **every push and pull_request** (no path filters) plus the real CA
  HTTP/mTLS integration E2E/failure-path Go test job; it never silently skips.
- `.github/workflows/load-baseline.yml` — CI scale profile (`ci`: 50,000
  devices, 250 req/s, 1,250 audit events/s, batch 500 per contract-v1.5.3
  §2.2), run on pushes to `main`/`integration/s13`, nightly schedule and manual
  dispatch; legacy 200k `full` profile is a non-blocking stretch under
  T158/T164, not a release gate.

The load traffic uses only external HTTPS + mTLS endpoints against a real CA
process and real Postgres. No internal function micro-benchmark is used as
performance evidence.

## Fixed profiles and assertions

The process reads the fixed profiles from `internal/loadtest/profile.go`, which
mirrors the contract-v1.5.3 profile table and budgets from
`docs/performance-baseline.md` (aligned by T169; the active contract pin is
`contract-v1.5.3`; profiles below are unchanged in parameters/thresholds):

| Profile | Devices / subjects / targets | HTTP rate | Warmup / measure | Rounds | Audit | Thresholds / use |
|---|---|---:|---|---:|---|---|
| `smoke` | 1,000 / 100 / 100 | 50 req/s | 5 s / 15 s | 1 | 50 events/batch, 100 events/s | §2.3 PR smoke (no §4 p95/throughput gates) |
| `stage0-5k` | 5,000 / 500 / 250 | 250 req/s | 30 s / 120 s | 1 | 500 events/batch, 1,250 events/s | S0 ≥247.5 req/s / ≥1,237.5 events/s; staged local budgets |
| `stage1-20k` | 20,000 / 2,000 / 1,000 | 500 req/s | 30 s / 120 s | 1 | 500 events/batch, 2,500 events/s | S1 ≥495 req/s / ≥2,475 events/s; staged local budgets |
| `stage2-50k` | 50,000 / 5,000 / 2,500 | 1,000 req/s | 60 s / 300 s | 3 | 500 events/batch, 5,000 events/s | S2 current target ≥990 req/s / ≥4,950 events/s; staged local budgets |
| `stage3-100k` | 100,000 / 10,000 / 5,000 | 1,000 req/s | 60 s / 300 s | 3 | 500 events/batch, 5,000 events/s | S3 only after S2 pass + user confirmation; staged local budgets |
| `ci` | 50,000 / 5,000 / 2,500 | 250 req/s | 30 s / 120 s | 1 | 500 events/batch, 1,250 events/s | §2.2 CI scale ≥247.5 req/s / ≥1,237.5 events/s; PG ≤2 GiB, temp ≤0.5 GiB |
| `full` | 200,000 / 20,000 / 10,000 | 1,000 req/s | 60 s / 300 s | 3 | 500 events/batch, 5,000 events/s | legacy S4 non-blocking stretch (same §4 thresholds) |

Under the contract-v1.5.3 budgets (aligned in T169), all staged profiles and
`ci` use batch size 500 and the §1.2 component budgets (Postgres 4 CPU/3.5 GiB
RSS, CA 4 CPU/1.5 GiB, mocks 1 CPU/0.5 GiB, harness 2 CPU/1.5 GiB, OS/headroom
5 CPU/9.0 GiB); staged S0–S4 and legacy `full` local storage budgets are
Postgres data+WAL ≤6 GiB (6,442,450,944 B), temp ≤1 GiB, total local peak
≤7 GiB (7,516,192,768 B), free reserve ≥2 GiB. The legacy `/data` ZFS
compatibility environment uses the same 6/7 GiB budgets and thresholds. The CI
profile keeps its §2.2 storage budgets (Postgres data+WAL ≤2 GiB, temp
≤0.5 GiB; total peak derived as Postgres+temp ≤2.5 GiB, free reserve ≥2 GiB).
`smoke` keeps its 0.5 GiB local peak budget and component limits.

Audit POST rate = `AuditEventsPerSec / AuditBatchSize`; the remaining
interactive rate = `HTTPRate - audit POST rate`; the six interactive endpoints
are split by relative weights `30:30:15:10:10:4` (sum 99) normalized over the
interactive rate. Derived rates: S0/CI audit 2.5 + 75/75/37.5/25/25/10 req/s;
S1 audit 5 + 150/150/75/50/50/20; S2/S3/S4/full audit 10 +
300/300/150/100/100/40; smoke audit 2 + 14.545…/14.545…/7.273…/4.848…/4.848…/1.939…
(interactive total 48 req/s).

Throughput is legal requests completed **within the measured window** (audit
batches included) divided by the actual measured-window elapsed seconds
(`actual_seconds`, measured from the warmup end to the actual window close;
warmup excluded); audit event throughput is the measurement-window `accepted`
receipt events divided by that same actual elapsed time. A measured request
that completes after the fixed window closes is classified `post_window`
(`metrics.post_window`) and excluded from measured legal/success/latency/
throughput statistics, so a slow drain cannot pass by keeping the configured
denominator. `wall_seconds` records the total time including post-window drain,
and post-window unexpected 5xx responses still fail the round.

### Measurement correctness and report fields (T160)

- **Latency denominator:** interactive/audit latency percentiles are computed
  over **dispatched measurement-window requests** (legal and failed attempts,
  including timeout errors) and exclude never-sent `dispatch_timeout`
  observations, warmup and post-window completions. `metrics.latency_denominator`
  records this basis. Dispatch lag (`request_flow[].dispatch_lag_max_ms/avg_ms`)
  is reported separately and noted in diagnostics when ≥1 ms.
- **Failure aggregation:** `metrics.error_counts[]` is a deterministic
  endpoint × phase (`warmup`/`measure`/`post_window`) × error-class aggregate
  using classes `timeout`, `connection`, `dispatch_timeout`, `http_status`,
  `audit_receipt`, `validation`, `harness_error`. `metrics.request_flow[]`
  records `offered`, `scheduled`, `sent`, `completed`, `legal`, `failed`,
  `timeout`, `dispatch_timeout`, `dropped` (always 0 — no silent scheduler
  drops) and dispatch-lag stats per endpoint × phase. `failure_samples` is
  bounded at 10 per endpoint+phase so warmup failures cannot starve
  measurement samples.
- **Scheduler capacity:** each endpoint gets
  `ceil(rate * MaxRequestTimeout) + 64` bounded dispatch slots. Arrivals stay
  open-loop fixed-rate; an arrival waits at most until its own request deadline
  for a slot. If the service stalls long enough to exhaust the real timeout
  window, the overflow is counted as `dispatch_timeout` (endpoint/phase/class),
  fails the round (`DISPATCH_TIMEOUT`), and for audit batches increments
  `never_sent_dispatch_timeout_*` without a ledger add. No
  `scheduler_queue_full` silent drop path remains.
- **Audit accounting:** `audit_integrity.measurement_accounting`,
  `.warmup_accounting` and `.post_window_accounting` separately track
  `scheduled_batches/events`, `never_sent_dispatch_timeout_batches/events`,
  `sent_batches/events`, `receipt_accepted/duplicates/rejected/errors` and
  `sent_unaccepted_events`. Audit ledger add occurs after batch build and
  before the HTTP attempt: never-sent dispatch timeouts never enter the ledger,
  sent-unaccepted batches do (so measurement loss is visible). §4
  loss/duplicate/rejected/receipt-error and exact export/chain membership
  assertions apply to the measurement phase only; warmup receipt
  errors/loss/unaccepted counts are reported separately and do not fail
  measurement integrity. Warmup and post-window events accepted by the server
  are still chain/export verified as part of the WORM stream.
- **Resource sampling:** CPU/RSS counter reads are timestamped at their
  read-instant midpoint; raw CPU peaks (`raw_peak_cpu_cores`) use cumulative
  counters over ≥1 s rolling windows and are never clamped to a budget or
  cgroup CFS quota. The display `peak_cpu_cores` is clamped only to the true
  physical process affinity/online CPU cap; a raw value above that cap is
  recorded in `resources.sampling_anomalies` and fails with
  `RESOURCE_SAMPLING_ANOMALY`, while budget evaluation always uses the raw
  value (so raw 4.2 cores against a 4-core budget fails even if display is
  clamped to 4.0). Cgroup RSS samples use `memory.current` for each sample and
  phase; `full_round_peak_rss_bytes` is the per-round peak of those
  `memory.current` samples (warmup + measure + post-window/export/cleanup),
  while kernel cumulative/container-lifetime `memory.peak` is tracked
  separately as `cumulative_memory_peak_bytes` for full-round context only and
  never leaks warmup/previous-round/export peaks into measurement or phase
  peaks or the per-round peak. Counter-resolution tolerance
  (`raw_peak_cpu_tolerance_cores`) accounts for quantization at an exact
  budget/cap boundary while preserving the raw peak: USER_HZ jiffy fallback
  scales by the number of independently quantized process counters (`N`
  processes × 10ms tick / elapsed, e.g. a 2-process mocks tree has 0.02 cores
  tolerance over 1s); high-resolution schedstat/usage_usec sampling counts
  threads/one counter and has only nanosecond/microsecond tolerance.
  `resources.window` states the measurement window scope
  (`warmup end → measure end`); each component's `peak_rss_bytes`/
  `raw_peak_cpu_cores`/`peak_cpu_cores`/`measurement_samples` are the
  measurement-window values used for §1.2 budgets, while
  `phases.{warmup,post_window,export_verify,cleanup}` are reported separately
  (not used for component RSS/CPU budget failures). OOM/restart flags and
  storage budgets (sampled by a separate goroutine over the full round,
  including the storage `docker exec du` probe decoupled from the CPU/RSS
  loop) remain fail-closed. Report JSON schema is **1.1** (additive over 1.0;
  new flow/error/phase/anomaly/raw-peak fields are added without breaking
  existing fields).

Assertions implement §4 of the baseline for every staged profile and `ci`
(`full` is the same §4 non-blocking legacy stretch): zero unexpected 5xx,
legal success rate ≥99.9%, interactive p95/p99 ≤250/500 ms and audit-batch
p95/p99 ≤500/1,000 ms, throughput ≥99% of the configured request/audit target,
measurement audit zero loss/duplicate/rejected/receipt-error with export/chain/
batch-signature verification, 100% ETag/304 correctness, measurement-window
component CPU/RSS budgets, full-round storage budgets, and cleanup. PR
`smoke` executes only the §2.3 assertions (no §4 p95/p99 or throughput gates;
it skips the controlled-ETag-change gate too) but still exercises and reports
those values so a slow drain is visible. Any failure leaves a non-zero exit
status, a report with `findings` and bounded `failure_samples`, and logs in the
evidence directory.

### Interpretation notes / contract-to-implementation alignment

- `GET /v1/approvals/pending` is a 200 list snapshot in the frozen
  `contract-v1.5.0` OpenAPI surface and CA handler; it has no ETag/304
  semantics. The contract baseline (`docs/performance-baseline.md` §2.1/§3/§4
  docs-only erratum) now documents this explicitly, and the harness sends no
  `If-None-Match` for that endpoint, asserts a 200 JSON snapshot with
  `server_time`, and counts 304 correctness strictly for the endpoints that
  define conditional requests (`GET /v1/ca/public-keys`,
  `GET /v1/revocations/krl`, `GET /v1/certificates/{request_id}`).
- Device mTLS certificates and audit migrations use the real CA mTLS/JWT/API
  code paths. The profile-sized dataset (5k/20k/50k/100k/200k/1k) is
  bulk-loaded with deterministic device keys, X.509 certificates and Postgres
  `COPY`; all active load devices are real registered devices that authenticate
  over TLS and upload device-signed audit batches. No private keys or database
  dumps are written to the repository or evidence directory.
- The CA service and mocks run with the reference component budgets:
  Postgres container `--memory=3328m --memory-swap=3328m` (3.25 GiB container
  cap, no swap, 256 MiB safety margin below the unchanged 3.5 GiB contract RSS
  budget because the first T169 VM diagnostic with a 3584m cap measured cgroup
  v2 `memory.current` 3,758,264,320 B > 3,758,096,384 B by 167,936 B despite
  `memory.max` exactly 3.5 GiB) with `--cpus=4` and local bind-mounted
  PGDATA/WAL, `GOMAXPROCS=4`/
  `GOMEMLIMIT=1280MiB` for CA, `GOMAXPROCS=2` for the harness. The CA process
  also defaults its Postgres pool to a bounded 64 connections
  (`SSHCA_DATABASE_MAX_CONNS`, 1–200) so its 4-CPU/1.5GiB budget is not starved
  behind audit ingestion or transaction commits. `scripts/loadtest.sh` starts
  the ephemeral Postgres container with the reference container limits and
  tuned checkpoint/WAL settings derived from production tuning
  (`checkpoint_timeout=30min`, `checkpoint_completion_target=0.9`,
  `wal_compression=zstd`, `wal_buffers=16MB`, `effective_io_concurrency=32`,
  `random_page_cost=1.1`, `commit_delay=1000`/`commit_siblings=5`,
  `maintenance_work_mem=512MB`, `work_mem=8MB`, `max_connections=200`,
  `autovacuum=off`, explicitly `fsync=on`, `full_page_writes=on`,
  `synchronous_commit=on`) while sizing shared buffers and WAL per profile to
  stay inside the contract storage budgets: `smoke` 512MB shared/256MB max
  WAL/64MB min WAL, `ci` (50k, 2 GiB budget) 2GB/768MB/192MB, and staged
  `stage0-5k`/`stage1-20k`/`stage2-50k`/`stage3-100k` plus legacy `full`
  (6 GiB local data+WAL budget) 2GB/2GB max WAL/256MB min WAL. T163 tightened
  the staged values to 1GB/256MB for the old compact-storage experiment; T169
  restored `max_wal_size=2GB`/`min_wal_size=256MB` for staged/full after the
  T164 checkpoint-tail diagnosis so checkpoints are less frequent while
  durability settings stay explicitly on and asserted. Smoke/CI WAL sizing is
  unchanged. Because background autovacuum/autoanalyze bursts do not compete
  with the measured window, per-round cleanup runs explicit `VACUUM (ANALYZE)`
  and the harness runs an explicit `ANALYZE` after each round's dataset/pending
  seed (before resource sampling and workload start) so planner statistics are
  fresh and deterministic. The production-tuned 2GB shared
  buffers/8GB max WAL/1GB min WAL would exceed the local/CI ephemeral storage
  budgets (and `smoke`'s 0.5 GiB budget), so the harness bounds them rather
  than copying those values blindly; profiles, thresholds and assertions are
  unchanged.
  Locally on 16+ CPUs `taskset` splits CA (4), mocks (1), harness (2) and
  Postgres (4, preferring distinct SMT siblings from the remaining CPUs)
  across the reference cores with the 4-CPU cgroup quota also applied to
  Postgres so a CFS quota period cannot burst above 4 cores between samples;
  in CI (and on smaller hosts) both mock services are still pinned to
  **one shared allowed CPU** with `taskset` when available, and each mock has
  `GOMAXPROCS=1`/`GOMEMLIMIT=192MiB` (combined 384MiB soft target). The sampler
  monitors both mock PIDs as one `mocks` component and asserts combined peak
  RSS ≤ 512MiB and CPU ≤ 1 core; CI otherwise leaves CA/harness CPU
  unrestricted per repository CI rules, while Postgres keeps its 4-CPU cgroup
  quota. Postgres data/WAL live in the local work directory under the resolved
  local root (VM ext4 root or legacy `/data` locally, runner disk in CI) and are
  measured through the running container via
  `docker exec <container> du -sb /var/lib/postgresql/data` (configured with
  `--postgres-data-container`, with a host-directory fallback) so non-root CI
  runners never walk container-owned (`uid 999`, `0700`) bind-mounted PGDATA.
  `--temp-dir` covers local temporary runtime keys/mTLS certificates/token
  secrets, live process logs, mock state and scratch/staging under `$WORK`.
  Evidence/WORM/report/log archives and `storage-environment.json` under
  `--evidence-dir` are retained archive output, not temporary scratch, and are
  not passed as `--temp-dir`; the free-space path still samples the local work
  filesystem, enforcing the `≥2 GiB` free reserve while the evidence archive is
  retained on the local volume. Explicit off-reference local paths are
  recorded in `report.notes` and metadata. NAS paths are never accepted as
  local work/evidence roots and are never passed to the storage sampler or
  Postgres.
- Storage sampling is fail-closed: a `WalkDir`/`Info` error, missing directory,
  container `docker exec`/parse error, empty container name, `statfs` error, or
  missing/zero available-space reading is recorded as a violation
  (`storage.errors`/`storage.free_bytes_valid=false`) and fails the round
  rather than being ignored. The container `du -sb` output must be a single
  non-negative integer byte count with an optional path.
- The controlled bundle ETag change invokes the external `ca-admin bundle
  generate` process with the harness database URL and a per-round local staging
  output file; it does not call `domain.NewTrustService` in-process as workload
  behavior. The T148 compose services are the same binaries/config/assets used
  here, and the T147 `ca-admin` bootstrap path imports the initial mock CA key.
- Local work/evidence storage and reference-storage note: T169 local mode
  resolves and validates local roots with `scripts/loadtest_storage.py` before
  creating directories. The approved VMware VM local ext4 root (for example
  `SSHCA_LOADTEST_LOCAL_ROOT=/home/wyz/trial`) is accepted without a false
  off-volume warning; work goes under `<root>/work/<profile>.XXXXXX` and
  evidence under `<root>/evidence/<profile>-<stamp>`. Legacy `/data`
  (`SSHCA_LOADTEST_LOCAL_ROOT` unset default `/data/sshca-loadtest`, or explicit
  `/data/...`) is accepted when `/data` is a local ZFS volume and the default
  `/data/sshca-loadtest` root itself already exists and is writable (create it
  before first use or set `SSHCA_LOADTEST_LOCAL_ROOT` to an existing allowed
  local directory). Allowed local filesystems are ext2/ext3/ext4 and zfs;
  `/var/tmp` (including symlink targets resolving into it), NAS/SMB/network,
  tmpfs/overlay/fuse/other filesystems, missing/unwritable roots or explicit
  targets, and symlinks to forbidden paths fail closed before directory
  creation. Explicit `--workdir`/`--evidence-dir` targets must exist, be
  writable, and contain no child symlinks (recursive walk without following
  links; e.g. `postgres-data`, `logs` or `round-*` symlinks are rejected before
  writes); an explicit allowed local path on a different local filesystem/device
  than the reference local root is accepted with an off-reference note in
  `report.notes` and `storage-environment.json`/`storage_environment`. The
  helper records resolved local root/workdir/evidence-dir, filesystem
  types/devices, free bytes at start and a lightweight cleaned-up IO probe
  (4 KiB fsync p50/p95 and 64 MiB sequential write/fdatasync MiB/s) in
  `$EVID/storage-environment.json`; the runner populates the additive
  `report.storage_environment` field and strictly validates metadata
  (`schema_version=1`, mode, paths/filesystems, free-byte fields, local
  validated/roots/probe success or conservative CI probe-error state) and fails
  closed on malformed metadata (direct-harness tests without the metadata file
  are unaffected). A local probe/metadata-write failure removes newly created
  default work/evidence/logs directories while leaving explicit directories
  untouched. Report schema stays 1.1. The runner removes the entire
  per-run work directory (including container-owned `uid 999` PGDATA via a
  one-shot root helper when needed) and records `runner_cleanup` status;
  evidence is retained under `--evidence-dir`. The contract baseline reference
  environment is a VMware Linux VM with 16 vCPU/16 GiB/no-swap and a local ext4
  VMDK with ≥20 GiB free; legacy `/data` ZFS is a recorded compatibility
  deviation rather than a reason to change profiles, budgets or assertions.
  The `--work-dir` local staging root is per-run ephemeral state: per-round
  controlled-change outputs are created there and the directory is removed and
  verified gone at round end (`cleanup.local_stage_removed`); it is not
  evidence storage. Evidence/log/WORM paths are under `--evidence-dir` only.
- Environment assessment: `report.json` records actual CPU cores, memory, swap,
  kernel, CI/runner identity and an `environment` block comparing them with the
  contract-v1.5.3 T167 16 vCPU/16384 MiB/no-swap VMware VM reference
  (`hardware_deviations`, per-axis deviation flags, unchanged-threshold
  policy). CI/host hardware differences are therefore visible in the
  machine-readable report and summary, not only workflow logs.
- Per-round cleanup and shared-runtime exception (contract baseline §1.3
  docs-only erratum, no wire change, `contract-v1.5.1` tag not moved):
  `scripts/loadtest.sh` generates the shared runtime keys/TLS certificates
  once per invocation under the private local `$WORK/runtime` and mock secret
  directories (mode `0600`, never in the repo/evidence). CA, mocks and
  Postgres reuse those shared keys across all rounds, so there are no
  per-round key files to delete after an individual round; they are removed
  when the run exits and `$WORK` is deleted (verified as `workdir_removed` in
  `runner_cleanup`; `SSHCA_LOADTEST_KEEP=1` is an explicit debug opt-out).
  Live CA/mock logs in `$WORK/logs` are likewise append-only per-run files.
  At each round end the harness records per-file offsets, copies that round's
  appended byte range to `round-N/logs/<name>` with byte counts and SHA-256 in
  the round report and `archive.json`, truncates/cleans transient DB rows plus
  `VACUUM`/checkpoint, removes per-round local staging (`local_stage_removed`)
  and checks disk headroom; it does not truncate the live log files mid-run.
  The runbook copies the full live `$WORK/logs` (including Postgres/migration/
  bootstrap logs) to the evidence `logs/` directory and removes `$WORK` at
  exit. The accepted per-round implementation is therefore log slicing and
  per-round hashed archiving plus transient-state/staging cleanup, with shared
  runtime logs/keys retained only for the duration of the run and removed at
  final cleanup — not per-round deletion of shared runtime keys or logs.
- **T151 `MarkIssued` issuance hot-path deviation (production semantic
  change):** `MarkIssued` now acquires the per-device authority advisory lock
  (`LockDeviceAuthority`) on every standard/BreakGlass issuance, reloads the
  request under the lock, and for standard issuance revalidates the initiating
  device (additional `GetDevice` query/reload) before committing terminal
  `FAILED`/`ISSUANCE_FAILED` when the device is missing or revoked. This is a
  deliberate correctness/fail-closed change with no wire/error-code change,
  but it adds transaction lock/query work to the `POST /v1/certificates`
  signing/issue path measured by `docs/performance-baseline.md` §2.1 (30%
  issuance weight) and is a performance-sensitive change under §5. T151 also
  wraps the signer-key guard check plus the signer call in a trust-advisory-
  lock transaction so CA-key deprecate/revoke cannot commit between check and
  sign; this adds trust-lock/transaction work to the issuance/signer path.
  **T151 itself explicitly does NOT satisfy the contract baseline §5
  rerun/cite requirement.** The historical T154 smoke/CI-scale reports below
  and any not-yet-rerun pre-T151 full profile predate this T151 change; they
  must not be cited as evidence for the T151 code. Final staged acceptance was
  later recorded by T164 official S0→S1→S2 PASS on 2026-12-27 on merged
  `c4d574ef35032c70848f4f704534f277854a0210` / `contract-v1.5.3` (S2 50k 3/3
  rounds; see the T164 official section below); no T151-only performance pass
  is claimed here. The legacy S4 200k full profile remains a non-blocking
  stretch and is not claimed passed.

### T157 audit-batch performance remediation and equivalence scope

T157 (`wuyuzaddd/ssh-ca-center#177`) addresses the audit-batch fan-out and
transaction contention observed by the full/CI profiles without changing the
frozen wire/API/JSON-schema/event/error/receipt semantics (`contract-v1.5.2`
docs-only pin; wire unchanged):

> **T162 follow-up (`wuyuzaddd/ssh-ca-center#182`):** the synchronous
> per-request linker wait and the batch-ingest chain-head critical section
> described in the historical T157 bullets below were superseded by T162.
> `Store.WithTx` now commits the durable outbox row (same transaction,
> `synchronous_commit=on`/`fsync=on`/`full_page_writes=on` unchanged) and only
> wakes a background single-writer linker after commit; both CA events and
> signed device batches (`append_seq` shared per batch with `append_pos` wire
> order) are linked asynchronously in bounded deterministic batches, with
> projection/hash work outside the `audit_chain` head lock and only a short
> optimistic-checked row/head UPDATE holding it. Request-context cancellation
> or a linker failure after commit does not fail the committed mutation or lose
> the pending link; the linker retries transient failures with bounded
> exponential backoff that notifications cannot bypass, plus a one-second
> safety sweep for missed/ambiguous commit wakeups. Export and hot purge wait
> outside their transactions using short pool queries that release connections
> between polls (safe for `SSHCA_DATABASE_MAX_CONNS=1`, pre-0019 schemas, and
> context cancellation; fail-closed via existing context/storage semantics, no
> new wire error) before reading or deleting chain ranges; crash
> restart/startup drain `BackfillAuditChain` links
> pending rows deterministically in `(append_seq, append_pos, event_id)` order
> with unchanged chain hashes, anchors and export formats. No migration was
> added: migration `0019` already supplies `append_seq`/`append_pos` and the
> partial unlinked index (T163 later adds `0026` for compact storage/export
> ranges; `0025` stays reserved).
> This is a correctness/lock-convoy change only: **no T162 performance
> acceptance pass is claimed by T162 itself**; official staged acceptance was
> later PASSED by T164 S0→S1→S2 on 2026-12-27 on merged
> `c4d574ef35032c70848f4f704534f277854a0210` / `contract-v1.5.3` (see the T164
> official section below).

- **Bulk audit ingest (historical T157; bypassed by T162 deferred
  linking):** `IngestBatch` resolves all event IDs in one
  `FindExistingAuditEvents` query (hot rows + tombstones) and appends accepted
  events through `AppendAuditBatch`: one chain-head `FOR UPDATE`, one
  in-memory sequential hash pass, one `COPY` of the batch rows with final
  `chain_seq`/hashes, one chain-head update, and the batch receipt stored
  atomically with the batch row. Existing per-event behavior is preserved for
  replay/conflict precedence, in-batch duplicates, tombstoned IDs,
  timing-based `rejected_event_ids`, rollback on receipt failure, and
  concurrent no-fork/contiguous batch ordering; memory and Postgres golden
  chain/export hashes are tested identical, and repositories without the
  optional bulk capabilities keep the per-event fallback.
- **Deferred CA audit outbox linking (historical T157; synchronous wait
  removed by T162):** state-changing transactions still
  insert their audit outbox row in the same transaction as the business write
  (fail-closed: no state change without the durable outbox row). Derived chain
  fields are then assigned by `auditChainLinker`, which coalesces concurrent
  committed outbox groups into one serialized chain-head splice instead of
  holding the chain lock for the whole business transaction. Each caller waits
  until its rows are linked before the transaction returns; `append_seq`
  preserves deterministic insertion order and the partial unique index keeps
  positive `chain_seq` unique. Both the outbox/business transaction and the
  derived link transaction commit synchronously (`synchronous_commit=on`,
  `fsync=on`, `full_page_writes=on`; no link-path weakening); if a crash occurs
  before a row is linked, it remains `chain_seq=0` and `BackfillAuditChain`
  (run by `Migrate` on the next startup) links it deterministically before
  verification. No event is dropped or reordered within a device batch, and
  concurrent tests cover no-fork/conflict/receipt rollback and crash-recovery
  linking.
- **Query/round-trip and lock changes:** secondary approver routes are
  materialized in `certificate_request_secondary_routes` with pending indexes;
  request/idempotency/audit writes are combined per statement (approval
  decisions, creation, issuance, purge paths keep optimistic revision,
  idempotency replay/conflict and fail-closed rollback semantics); lock-and-get
  PL/pgSQL helpers acquire the same trust/device/idempotency/audit-batch
  advisory locks and use a fresh READ COMMITTED snapshot for the follow-up
  read; device auth/heartbeat and approval activity throttle only the
  best-effort timestamp writes (1 minute/1 hour freshness bounds preserve the
  lifecycle rules); the KRL steady-state fast path reads pending revocations
  before the latest version so a concurrent rebuild cannot be missed, with a
  regression test. Superseded/hot-insert-only indexes are dropped while the
  chain/claim/membership queries stay indexed; `audit_events`/`audit_chain`
  verification and export contracts are unchanged.
- **Canonicalization/export/verifier fast paths:** strict JSON parser,
  timestamp cache, precomputed RFC 8785 hash preimages, streamed WORM
  directory verification and batched manifest upserts are covered by
  independent-reference equivalence tests and golden chain/export fixtures;
  malformed input, rollback, signature, membership, projection-version and
  purge-anchor behavior remain fail-closed.
- **Harness (T157 scope):** deterministic dataset/workload bytes, profiles,
  thresholds and assertions were unchanged by T157; faster deterministic
  key/JSON generation, prebuilt target descriptors, complete multi-thread
  child-process accounting, accurate sampler timestamps and fail-closed storage
  checks are behavior-equivalent harness optimizations. Ephemeral Postgres
  tuning stays within the profile storage budgets as documented above.

### T160 staged profiles and measurement-correctness fixes

T160 (`wuyuzaddd/ssh-ca-center#180`, S13-fix-4) implements the T158 staged
profile table and fixes the measurement artifacts diagnosed in T157 without
changing server/API/wire/contract semantics:

- **Profiles:** `stage0-5k`, `stage1-20k`, `stage2-50k`, `stage3-100k` added
  exactly per contract-v1.5.2 §1.1/§2.1; `ci` redefined to the §2.2 50k
  devices / 250 req/s / 1,250 events/s / batch 500 profile with PG ≤2 GiB and
  temp ≤0.5 GiB; `smoke` (§2.3) and legacy 200k `full` parameters/budgets are
  unchanged; at T160 all profiles reported `BaselineContract: contract-v1.5.2`
  (T168 synced the active pin/report constant to `contract-v1.5.3`; T169 later
  aligned the harness environment/budgets/paths with contract-v1.5.3). Endpoint
  rates follow the explicit audit/interactive arithmetic above.
- **Sampler:** CPU/RSS counter timestamps are anchored to the read instant
  (before/after midpoint); peaks use cumulative counters over ≥1 s rolling
  windows and clamp to the detected affinity/cgroup cap; storage sampling runs
  in a separate goroutine from the CPU/RSS monitor loop; component CPU/RSS
  budgets use only the fixed measurement window (`warmup end → measure end`)
  while warmup/post-window/export-verify/cleanup peaks are reported separately
  and storage/OOM/restart checks still cover the full round.
- **Scheduler:** fixed-rate open-loop arrivals use bounded per-endpoint
  dispatch slots (`ceil(rate * MaxRequestTimeout) + 64`) and record an explicit
  `dispatch_timeout` (fail-closed finding, per-endpoint/phase/class count)
  instead of the old silent `scheduler_queue_full` drop when genuine capacity
  is exhausted past the request deadline; offered/scheduled/sent/completed/
  failed/timeout/dispatch_timeout/dropped and dispatch-lag diagnostics are in
  `request_flow`. A canceled scheduler before the window closes records all
  remaining offered arrivals as `unscheduled`/`dropped`/failed with
  `context_cancelled` error counts, returns the cancellation error, and fails
  the round with `CONTEXT_CANCELLED`/`SCHEDULER_INCOMPLETE`; `Evaluate` asserts
  `offered == scheduled + unscheduled`, per-row `completed == sent +
  dispatch_timeout`, and total `scheduled == completed`.
- **Reporting/audit:** endpoint×phase×error-class counts and bounded
  per-endpoint+phase failure samples are in report JSON; latency denominator is
  documented; warmup and post-window audit receipt accounting is separate from
  the measurement integrity/export/chain assertions; never-sent dispatch
  timeouts are distinguished from sent-unaccepted batches (ledger add timing).
- **CI:** the reusable `load-baseline.yml` workflow now runs the contract §2.2
  50k `ci` profile; PR smoke remains the §2.3 lightweight profile. Staged
  acceptance runs S0→S1→S2 (S3 only after S2 pass + user confirmation) and
  their stage reports were executed by T164 and PASSED on 2026-12-27 on merged
  `c4d574e` / `contract-v1.5.3` (see the T164 official section below); S3 was
  not run and legacy 200k `full` remains a non-blocking stretch.

## Commands

Prerequisites: Go 1.24, Docker Engine + Compose v2, `curl`, Python 3, and a
contract checkout at `contract-v1.5.3` (set `SSHCA_CONTRACT_DIR` if it is not
the sibling `../sshCA-center`, which must be linked to the pinned checkout for
the Go `replace` used by all CA builds).

```bash
# PR CI lightweight smoke (1k devices, 50 req/s, 15s window; §2.3 assertions:
# no unexpected 5xx, legal statuses, ETag/304, audit export/chain, cleanup; no
# p95/p99 or ETag-change gate). Safe to run often; cleans up state. On the VM
# ext4 reference set SSHCA_LOADTEST_LOCAL_ROOT=/home/<user>/trial (or use an
# existing writable legacy /data/sshca-loadtest ZFS default); explicit
# evidence/workdir target dirs must exist and contain no child symlinks.
SSHCA_CONTRACT_DIR=/path/to/ssh-ca-center-contract-v1.5.3 \
SSHCA_LOADTEST_LOCAL_ROOT=/home/wyz/trial \
  scripts/loadtest.sh --profile smoke

# CI scale profile (§2.2): 50k devices, 250 req/s, 1,250 audit events/s,
# batch 500, 30s warmup + 120s measure, 1 round; PG <=2 GiB/temp <=0.5 GiB.
# In CI, --evidence-dir points at the workspace artifact directory; local
# runs default under SSHCA_LOADTEST_LOCAL_ROOT (or an existing legacy /data/sshca-loadtest).
SSHCA_CONTRACT_DIR=/path/to/ssh-ca-center-contract-v1.5.3 \
  scripts/loadtest.sh --profile ci

# Staged S0/S1 regression ladder (contract-v1.5.3 staged budgets: PG data+WAL
# <=6 GiB/temp <=1 GiB/local peak <=7 GiB/free >=2 GiB; 30s warmup + 120s
# measure, 1 round; run S0 then S1 before attempting S2).
SSHCA_CONTRACT_DIR=/path/to/ssh-ca-center-contract-v1.5.3 \
SSHCA_LOADTEST_LOCAL_ROOT=/home/wyz/trial \
  scripts/loadtest.sh --profile stage0-5k
SSHCA_CONTRACT_DIR=/path/to/ssh-ca-center-contract-v1.5.3 \
SSHCA_LOADTEST_LOCAL_ROOT=/home/wyz/trial \
  scripts/loadtest.sh --profile stage1-20k

# Current acceptance target S2 (50k devices, 1,000 req/s, 5,000 audit
# events/s, batch 500, 60s warmup + 300s measure, 3 independently-judged
# rounds; staged 6/7 GiB budgets). T164 official S0→S1→S2 PASS recorded
# 2026-12-27 on merged c4d574e / contract-v1.5.3 (see T164 section).
SSHCA_CONTRACT_DIR=/path/to/ssh-ca-center-contract-v1.5.3 \
SSHCA_LOADTEST_LOCAL_ROOT=/home/wyz/trial \
  scripts/loadtest.sh --profile stage2-50k

# S3 (100k/1,000 req/s/5,000 events/s, 3 rounds) only after S2 passes all 3
# rounds with no waiver and the user explicitly confirms.
SSHCA_CONTRACT_DIR=/path/to/ssh-ca-center-contract-v1.5.3 \
SSHCA_LOADTEST_LOCAL_ROOT=/home/wyz/trial \
  scripts/loadtest.sh --profile stage3-100k

# Legacy 200k full profile (non-blocking stretch; NOT a release gate and not
# claimed as passed). VM reference 16 vCPU/16 GiB/no-swap/local ext4, 3 rounds
# of 300s after 60s warmup (legacy /data ZFS also accepted under the same
# 6/7 GiB budgets).
SSHCA_CONTRACT_DIR=/path/to/ssh-ca-center-contract-v1.5.3 \
SSHCA_LOADTEST_LOCAL_ROOT=/home/wyz/trial \
  scripts/loadtest.sh --profile full

# Local short sanity check of the full-profile rate for debugging only (one
# round; NOT a 3-round release full-profile claim; the report records the
# override in notes):
SSHCA_CONTRACT_DIR=/path/to/ssh-ca-center-contract-v1.5.3 \
SSHCA_LOADTEST_LOCAL_ROOT=/home/wyz/trial \
  scripts/loadtest.sh --profile full --rounds 1
```

The script prints the evidence path and exits non-zero on any assertion or
infrastructure failure. `report.json` (and `round-N/report.json`) is the
machine-readable evidence; `summary.txt` is a human summary; `logs/` holds CA,
mock, migration and Postgres logs; `storage-environment.json` records the
resolved local root/workdir/evidence-dir, filesystem types/devices, free bytes
at start, cleaned-up IO probe and off-reference notes. Each round is archived
independently under `round-N/`:

- `round-N/worm/` — streamed WORM JSONL export, sidecars and manifest verified
  by the harness;
- `round-N/logs/` — per-round slice of the live CA/mock log files with byte
  counts and SHA-256 in the report/archive;
- `round-N/report.json` — round metrics/findings/resources/cleanup;
- `round-N/archive.json` — deterministic manifest with report/WORM/log hashes,
  WORM file count/bytes, local-stage-removal and transient-row-cleanup fields.

Between rounds the harness archives that round's per-file log slice (byte
counts + SHA-256 in `round-N/report.json` and `round-N/archive.json`), truncates
transient DB tables, vacuums/checkpoints, removes per-round local staging
(temporary controlled-bundle outputs), and verifies local disk headroom.
Live CA/mock logs and the shared runtime TLS/token/mock keys are per-run
resources under `$WORK` shared across rounds; they are not deleted per round
because no per-round key files exist, and are removed at final run exit after
the full logs are copied to evidence. Evidence is only written under the
evidence directory (resolved local VM ext4/ZFS root for local runs, workspace
artifact for CI, or an explicit archive path). `ca-loadtest finalize` merges
the runner's container/workdir cleanup status and any helper off-reference
path notes into `report.json` after the script stops services and removes
local state.

Sample post-run checks:

```bash
jq '.passed, .baseline_contract, .findings, .notes, .storage_environment,
    .rounds[] | {round, passed,
      flow: .metrics.request_flow,
      errors: .metrics.error_counts,
      audit_measurement: .metrics.audit_integrity.measurement_accounting,
      audit_warmup: .metrics.audit_integrity.warmup_accounting,
      resources: {passed: .metrics.resources.passed, window: .metrics.resources.window, components: .metrics.resources.components},
      cleanup: .metrics.cleanup.passed}' \
  /home/wyz/trial/evidence/stage2-50k-*/report.json
```

### T161 shared issuance trust lock (performance observation)

T161 (`wuyuzaddd/ssh-ca-center#181`) changes ordinary issuance from the
exclusive trust advisory transaction lock to the shared lock on the same key
(`pg_advisory_xact_lock_shared(1397966915)`, migration `0024`), held across key
validation and the signer call; CA-key/bundle/KRL mutations keep the exclusive
`pg_advisory_xact_lock(1397966915)`. Wire/API/error/certificate/audit semantics,
thresholds, and durable transaction settings (`synchronous_commit`/`fsync`/
`full_page_writes`) are unchanged.

Local same-host observation on an isolated temp Postgres 16 container using
the real HTTP approval-decision handler, real Postgres store and a mock signer
with a fixed 31 ms signing latency, 48 decisions at concurrency 8 (local
`scripts/agent-test.sh` 4-CPU `taskset` limits; not a T164 stage run). Saved
diagnostic logs from the temporary benchmark test:
`/tmp/opencode/t161-perf-baseline.log` and
`/tmp/opencode/t161-perf-shared.log` (not committed evidence).

- Exclusive 0023 helper baseline (3 saved runs): 24.79 req/s, p50 313 ms, p95
  464 ms; 28.42 req/s, p50 261 ms, p95 317 ms; 27.92 req/s, p50 257 ms, p95
  360 ms.
- Shared 0024 helper (3 saved runs): 73.78 req/s, p50 94 ms, p95 145 ms;
  48.78 req/s, p50 118 ms, p95 345 ms; 37.10 req/s, p50 151 ms, p95 542 ms.
  The later runs show host-load variance (a concurrent test process on the
  shared host); all three shared runs stayed above the exclusive baseline
  throughput and had 0 failed decisions.
- The barrier regression tests also prove two decision/auto-sign/BreakGlass
  issuance transactions reach the signer concurrently under the shared lock
  (the exclusive helper times out with only 1 of 2 arriving).

This supports the T157/T161 diagnosis that the global exclusive trust lock
serialized ~31 ms signer latency at ~30 req/s. It is supporting local
observation only and does **not** replace the T164 official staged-profile
acceptance or the contract §5 rerun/cite requirement; the T164 official
S0→S1→S2 acceptance subsequently PASSED on 2026-12-27 on merged `c4d574e` /
`contract-v1.5.3` (see the T164 official section below).

### Local staged/full-profile runbook (contract-v1.5.3 VM reference: 16 vCPU / 16 GiB / no swap / local ext4)

1. Confirm no other heavy processes are running (`uptime`/`free -m`); the
   measurement reference is the contract-v1.5.3/T167 VMware Linux VM with
   16 vCPU, 16 GiB RAM, no swap and a local ext4 single-file VMDK (≥20 GiB
   free). Local non-CI runs use the allowed-local-path matrix:
   - VM ext4 root: set `SSHCA_LOADTEST_LOCAL_ROOT=/home/<user>/trial` (must
     exist and be writable on local ext2/ext3/ext4); work is created under
     `<root>/work/<profile>.XXXXXX` and evidence under
     `<root>/evidence/<profile>-<stamp>`. This is the reference local storage
     and produces no off-volume warning.
   - Legacy `/data` local ZFS compatibility: leave
     `SSHCA_LOADTEST_LOCAL_ROOT` unset (default `/data/sshca-loadtest`) or set
     an explicit `/data/...` path; `/data` must exist, be writable and be local
     ZFS, and the default `/data/sshca-loadtest` root itself must already exist
     and be writable (create it first or set `SSHCA_LOADTEST_LOCAL_ROOT` to an
     existing allowed local directory). The same 6/7 GiB budgets/thresholds
     apply and the ZFS deviation is recorded.
   - Unsupported paths fail closed before directories are created: `/var/tmp`
     (including symlinks resolving into it), NAS/SMB/network, tmpfs/overlay/
     fuse/other filesystems, missing/unwritable roots or explicit targets and
     symlinks to forbidden paths. There is no silent fallback. Explicit
     `--workdir`/`--evidence-dir` targets must already exist, be writable and
     contain no child symlinks (recursive check rejects e.g. `postgres-data`,
     `logs` or `round-*` links); an explicit allowed local target on another
     local filesystem/device than the reference root (e.g. VM ext4 root vs
     `/data` ZFS) is accepted with an off-reference note in
     `report.notes`/metadata.
   Confirm the chosen local volume has enough space for the peak plus the end
   reserve (staged/full: Postgres data+WAL ≤6 GiB, temp ≤1 GiB, local total
   peak ≤7 GiB, end free ≥2 GiB — plan at least ~9 GiB free before a run; CI
   ≤2 GiB/≤0.5 GiB derived ≤2.5 GiB; smoke local peak ≤0.5 GiB). The script
   records `storage-environment.json` (paths, filesystem types, free bytes at
   start, cleaned-up 4 KiB fsync p50/p95 + 64 MiB sequential IO probe) and the
   harness includes `storage_environment` in `report.json`.
2. Put the contract checkout at `contract-v1.5.3` outside the CA repo and set
   `SSHCA_CONTRACT_DIR`.
3. No NAS mount is required or accepted for local work/evidence: evidence
   defaults under `<SSHCA_LOADTEST_LOCAL_ROOT>/evidence/` (or legacy
   `/data/sshca-loadtest/evidence/`); CI writes to its workspace artifact
   directory and uploads it. Never place secrets/NAS credentials in the repo.
   Explicit `--workdir`/`--evidence-dir` overrides are validated and respected
   as above; any explicit off-reference local path is logged and recorded in
   `report.notes` and metadata.
4. Run stages strictly in order: `stage0-5k`, `stage1-20k`, then `stage2-50k`
   (3 rounds). `stage3-100k` only after all S2 rounds pass with no waiver and
   explicit user confirmation. `full` 200k is a non-blocking legacy stretch
   and must not be claimed passed unless all 3 rounds pass. Use `--rounds 1`
   only for a non-release diagnostic.
5. Verify `report.json` has `passed: true`, each round passed independently
   (3/3 for S2/S3/full), `request_flow[].dropped == 0` and no
   `dispatch_timeout`/findings, `audit_integrity.measurement_accounting` has
   `sent == accepted` with zero duplicates/rejected/errors/never-sent and
   `export_verified: true` (warmup accounting separate), `resources.window`
   identifies the measurement window and component measurement peaks are
   within budgets, `resources.storage` peaks are within 6/1/7 GiB and end
   free ≥2 GiB, each `round-N/archive.json` exists with
   matching hashes/logs/WORM, `storage_environment` records resolved
   paths/filesystem/free-space/IO probe and `environment` records actual
   hardware/storage deviations, `report.notes` records any off-reference
   paths, `runner_cleanup` shows container/workdir removed and zero leftover
   processes, and archive the evidence path/SHA-256 in the ticket/handoff
   record.

On failure the script prints component log tails, stops services, removes the
container and workdir (unless `SSHCA_LOADTEST_KEEP=1` is set explicitly for
debugging), merges cleanup into the report, and exits non-zero. Do not edit
thresholds or durations to make a run pass; any environment/hardware deviation
must be recorded in the report/issue and a contract docs-only revision is
required before changing the baseline.

### Current evidence status (official staged acceptance PASS; earlier failures historical)

**Official staged acceptance PASSED.** T164
(`https://github.com/wuyuzaddd/ssh-ca-center/issues/184`) official S0→S1→S2
acceptance PASSED on 2026-12-27 on merged `c4d574e` / `contract-v1.5.3`
(final `integration/s13` `687b19d` includes T171/T172 fixes merged via PRs
https://github.com/wuyuzaddd/ssh-cert-authority/pull/20 and
https://github.com/wuyuzaddd/ssh-cert-authority/pull/21 and T164 docs PR
https://github.com/wuyuzaddd/ssh-cert-authority/pull/22; S2 50k 3/3 rounds;
see the T164 official section below). S3 100k has not been run and requires
explicit user confirmation after S2; S4 200k remains a non-blocking stretch;
manual gates remain not executed. Historical T154/T156 artifacts below were
archived on the S13 NAS (`/mnt/sshca-nas/tmp/sshca-s13/`, now unmounted); local
runs since T169 use the resolved local root (`SSHCA_LOADTEST_LOCAL_ROOT`, for
example `/home/wyz/trial` on the VMware ext4 VM reference, or legacy
`/data/sshca-loadtest` ZFS) with evidence under `<root>/evidence/` (hashes are
SHA-256 unless stated otherwise). Historical runs at earlier commits predate
T160's staged-profile/measurement fixes (and the T169 budget/environment
alignment) and are retained for traceability only; they are not current
staged-profile capacity evidence. T160/T157/T163/T164-trial/T169 failures and
diagnostics below are historical and were superseded by T171/T172 fixes and
the T164 official PASS.

#### T160 harness/profile validation evidence on `/data` (commit `3cb77050390cddcc5c040d3d792a3b4ab48ea7c8`)

Host: 12 vCPU, 8192 MiB RAM, swap 0, `meets_reference=true`; `/data` is the
40 GiB ZFS tuned local volume (recorded environment/storage deviation; no
thresholds/budgets relaxed). Work/evidence used the tuned local `/data`
defaults; both runs finalized with `postgres_container_removed=true`,
`workdir_removed=true`, `leftover_processes=0` and `/data` free reserve well
above 2 GiB. Runs are at the T160 implementation commit listed above; the T157
full/smoke/CI artifacts below predate T160 and are historical only.

| Profile | Result | Evidence directory on `/data/sshca-loadtest/evidence/` | `report.json` SHA-256 | `summary.txt` SHA-256 | `round-1/archive.json` SHA-256 |
|---|---|---|---|---|---|
| `smoke` | **PASS** | `t160-smoke-20261219T080954Z` | `9ad1a7f89bbc46f9caf42b864b21ee8adfe80362dc4a143f54501389282c27e4` | `ee884b3f1ae086b98946ea81867ecca44c11a8046d94b1301e8feb72a3d37c66` | `398d439ab372f83320b8b0f840742a1a913031ba59145e109e7d17d135b48323` |
| `stage0-5k` | **FAIL (latency findings only)** | `t160-stage0-5k-20261219T081047Z` | `f2ca071d40715eec83b133f7f772ffaeb22d16d648d73fa7cb47a5d1f181b7b0` | `e28e74df75959fd97f00ae072277352219e2c98afcd0509b5d513879a872539a` | `6a057a099d8fe24133b102e7585a05784262093ca3fb747d4eca96a6bd889d24` |

- `smoke`: 750/750 legal, 0 5xx, interactive p50/p95/p99
  6.66/87.48/145.93 ms, audit p95/p99 96.64/96.86 ms, audit 2,000/2,000
  accepted verified; measurement accounting scheduled 30/1,500, sent 30/1,500,
  accepted 1,500, never-sent 0, errors 0; warmup accounting separate
  (10/500 accepted); ETag 304 201/201, 200 119/119 with bundle-1→bundle-2
  change; `request_flow` all endpoints has `dropped=0`, no dispatch_timeout;
  measurement-window resources passed (Postgres 0.94/4 cores 133 MiB/3 GiB,
  CA 0.55/4 37 MiB/1.5 GiB, mocks 0.02/1 18 MiB/0.5 GiB, harness
  0.28/2 53 MiB/1.5 GiB; warmup/export/cleanup peaks reported separately);
  storage 66.6 MB/512 MiB peak, free 39.9 GB; cleanup PASS.
- `stage0-5k` evidence (1 round, 30 s warmup / 120 s measure, 5k devices,
  250 req/s target): legal success **1.000000** (29,975/29,975), 0 unexpected
  5xx, throughput **249.79 req/s** (target ≥247.5), audit throughput
  **1,250.00 events/s** (target ≥1,237.5), ETag/304 8,280/8,280 and
  4,920/4,920 with bundle change, audit measurement 300 batches/150,000
  events sent = accepted, 0 duplicate/rejected/receipt errors/never-sent,
  export/WORM chain verified (740 files), cleanup PASS. **Findings:**
  `LATENCY_INTERACTIVE_P95` (p95 276.63 ms >250), `LATENCY_INTERACTIVE_P99`
  (p99 689.06 ms >500), `LATENCY_AUDIT_P95` (557.72 ms >500); audit p99
  834.39 ms. No harness/scheduler artifact was observed: all error_counts
  empty, `request_flow` dropped=0/dispatch_timeout=0 across endpoints,
  dispatch lag avg ~1–2 ms (max under ~110 ms), 25 post-window completions
  excluded; measurement-window resources passed (Postgres 3.93/4 cores 819 MiB/3 GiB, CA 2.18/4 108 MiB/1.5 GiB, mocks 0.17/1
  26 MiB/0.5 GiB, harness 1.01/2 143 MiB/1.5 GiB; storage Postgres 1.41 GB/
  4 GiB, temp 0.97 MB/1 GiB, total 1.41 GB/5 GiB, free 39.58 GB). This was a
  genuine stage threshold FAIL on this branch/base commit at that time (not a
  contract staged acceptance pass); later T171/T172 query-plan fixes and the
  T164 official S0→S1→S2 PASS on 2026-12-27 on merged `c4d574e` /
  `contract-v1.5.3` superseded this historical diagnostic.

#### T160 review-fix revalidation on `/data` (commit `55b29b746deb982f3971226d0fb94099fa077f1e`)

The first review of T160 identified blocking/medium findings in the harness:
cgroup RSS used cumulative `memory.peak` for phase samples, raw CPU peaks were
silently clamped to a cap/budget and could hide real over-budget usage,
scheduler cancellation before window close could leave arrivals unscheduled
without failing the round, and some docs still carried pre-T160 caveats.
Fixes are in commits `94e07a1` and `55b29b7` (on top of `e6ffe60`):

- Cgroup RSS phase samples now read `memory.current`; kernel cumulative
  `memory.peak` is tracked separately as `cumulative_memory_peak_bytes`
  (container-lifetime), while `full_round_peak_rss_bytes` is the per-round
  peak of `memory.current` samples. Regression uses fake cgroup files with
  `memory.peak` > every phase `memory.current` and verifies
  warmup/measure/export/cleanup phase isolation and measurement-window budget
  behavior.
- `raw_peak_cpu_cores` is preserved per phase and component; display
  `peak_cpu_cores` clamps only to the physical affinity/online CPU cap, and
  raw values above that cap produce `resources.sampling_anomalies` plus the
  `RESOURCE_SAMPLING_ANOMALY` finding. Budget evaluation uses raw peaks (so
  e.g. raw 4.2 cores against a 4-core budget fails instead of becoming 4.0);
  CFS quota is not used as a clamp for ≥1 s windows.
- Canceled/incomplete scheduling records remaining offered arrivals as
  `unscheduled`/`dropped`/failed with `context_cancelled` error counts,
  returns the cancellation error, and fails the round with
  `CONTEXT_CANCELLED`/`SCHEDULER_INCOMPLETE`; `Evaluate` checks
  `offered == scheduled + unscheduled`, `completed == sent + dispatch_timeout`,
  and total `scheduled == completed`.
- CPU sampling restores high-resolution per-thread schedstat (nanoseconds)
  after process-tree discovery and RSS/thread enumeration, with a tight
  midpoint timestamp around just the sorted counter reads so thread-scan read
  skew cannot reproduce the old impossible-peak artifact; USER_HZ jiffy
  fallback reads only `/proc/<pid>/stat` ticks inside the weighted timestamp
  window (RSS/statm is pre-collected) and carries the number of independently
  quantized process counters so tolerance scales by `N` (2-process 1.02
  passes at a 1-core budget/cap, 1.03 fails). Tests cover single- and
  multi-process tick-quantized boundary samples, high-res boundary samples,
  multi-process/multi-thread accounting, and the prior anchored-window
  artifact regression.
- Report `schema_version` bumped to **1.1** (additive over 1.0; 1.0 readers
  keep existing fields). Pre-T160 caveats in `docs/deployment.md`,
  `docs/performance-testing.md` and `CA-SERVICE.md` were corrected to point
  staged acceptance to T164, which later PASSED official S0→S1→S2 on
  2026-12-27 on merged `c4d574e` / `contract-v1.5.3` (see the T164 official
  section below).

Fail-before evidence: temporary reproducible probes run against pre-fix
commit `e6ffe60` in an isolated archive (not committed; log
`/tmp/opencode/t160-review-fail-before.log`) failed:
`readCgroupMemory` returned cumulative `memory.peak` 943,718,400 instead of
`memory.current` 104,857,600, and canceled scheduling returned nil error with
no `SCHEDULER_INCOMPLETE` finding. Earlier baseline probes against `ad4f7a4`
(log `/tmp/opencode/t160-fail-before.log`) failed staged profile lookup/CI
50k, warmup audit leakage (`AUDIT_LOSS 7500 vs 5000`, `AUDIT_RECEIPT 5`),
failure-sample starvation (`50/50` warmup), `scheduler_queue_full` drops
(50 samples) and sampler 23.38/12-core overreport. Pass-after targeted tests
and the end-to-end warmup-audit-failure real-CA/WORM test are green
(latest third-re-review pass-after log
`/tmp/opencode/t160-rereview4-pass-after.log`; full/race logs
`/tmp/opencode/t160-rereview4-full-test.log`,
`/tmp/opencode/t160-rereview4-race-loadtest.log`; earlier second-re-review
logs `/tmp/opencode/t160-rereview-*.log` including the contract wrapper log
are retained).

Validation at `55b29b7`:

| Profile | Result | Evidence directory on `/data/sshca-loadtest/evidence/` | `report.json` SHA-256 | `summary.txt` SHA-256 | `round-1/archive.json` SHA-256 |
|---|---|---|---|---|---|
| `smoke` | **PASS** | `t160-review-smoke-20261219T085737Z` | `7f23719d92850996de293692aee7add86c655df9852104e7e1e160b9f7940f9a` | `7d8acaa2abb01fc141ba49dc2b9ab7ce06bdcfb6b55e2b8283574346ad18caae` | `929811b27e70baa7b0922c22896dfb24dd56d2c0a9fd5b30afe997852ca21f21` |
| `stage0-5k` | **PASS** (1 round; near latency limits) | `t160-review-stage0-5k-20261219T085822Z` | `30cf65ec33026af857e84ea1e99540d6c8d46a0004a566ed64f7e6de001bfbb7` | `abf67ebbb5ce42338fd825eca063f779536bb1d2a54dc31d1a18c957221ab915` | `7af77629c0cd1f912046e6ce0c54a0d6dc072411dce7b73072c81d5d71187da4` |

- Both reports record `schema_version: "1.1"`, `passed: true`, clean
  `runner_cleanup` (container/workdir removed, 0 leftover processes, free
  space ~39.5 GB), and `/data` work directory empty after runs.
- `smoke`: 750/750 legal, 0 5xx, interactive p95/p99 48.12/180.07 ms, audit
  p95/p99 90.63/311.94 ms, audit measurement 30 batches/1,500 events
  sent=accepted with export verified (80 files), warmup accounting separate,
  flow `dropped=0`/`dispatch_timeout=0`, resources PASS with
  `raw_peak_cpu_cores` matching display and no sampling anomalies; measurement
  peaks Postgres 0.36/4 cores 129 MiB, CA 0.21/4 36.5 MiB, mocks 0.01/1
  18.5 MiB, harness 0.06/2 39.5 MiB; full-round RSS peak tracked separately.
- `stage0-5k`: 1 round (30 s warmup / 120 s measure), legal success
  **1.000000** (29,994/29,994; 6 post-window completions excluded), 0 5xx,
  throughput **249.95 req/s** (target ≥247.5), audit **1,250 events/s**
  (target ≥1,237.5), interactive p50/p95/p99 15.79/228.56/486.05 ms
  (thresholds 250/500), audit p50/p95/p99 138.82/480.50/657.23 ms (thresholds 500/1,000), ETag 304 8,280/8,280 and 200
  4,920/4,920 with bundle change, audit measurement 300 batches/150,000 events
  sent=accepted, 0 duplicate/rejected/errors/never-sent, export/WORM verified
  (741 files), cleanup PASS, flow all endpoints `dropped=0` and no
  `dispatch_timeout`. Resources PASS with no sampling anomalies: measurement
  peaks Postgres 3.86/4 cores 809 MiB, CA 2.31/4 101 MiB, mocks 0.16/1
  25.7 MiB, harness 0.93/2 144 MiB; full-round RSS peaks tracked separately
  (Postgres 1.03 GiB, harness 323 MiB); storage Postgres 1.41 GB/4 GiB, temp
  0.97 MB/1 GiB, total 1.41 GB/5 GiB, free 39.48 GB. Latency is close to the
  thresholds (audit p95 480.5 ms vs 500 ms); this was a single-round validation
  run, not S2/T164 staged acceptance at that time, and an earlier pre-fix run at
  `3cb7705` failed latency thresholds (p95/p99 276.63/689.06, audit p95
  557.72 ms). T164 official S0→S1→S2 acceptance subsequently PASSED on
  2026-12-27 on merged `c4d574e` / `contract-v1.5.3`; this historical T160
  single-round result is retained as traceability only.

#### T160 second re-review fixes and merged-T161 validation (commit `b789e974af93438348c5ac363372bd0351fccd94`)

After the review-fix revalidation above, a second re-review found one MED and
four LOW items; all were fixed before final validation:

- **High-resolution CPU sampling restored:** per-thread `schedstat` runtime
  (nanoseconds) is summed after process-tree discovery and RSS/thread
  enumeration, with the timestamp anchored tightly to the sorted counter read
  (slow children/thread scans are excluded). USER_HZ jiffy fallback reads only
  `/proc/<pid>/stat` ticks inside the weighted window and carries per-sample
  quantized-counter count/resolution metadata so tolerance is
  `N/(USER_HZ*elapsed)` (`raw_peak_cpu_tolerance_cores`); raw peaks stay
  authoritative and unclamped. Boundary tests verify 2-process fallback ticks
  at 1.02 cores over 1 s pass at a 1-core budget/cap while 1.03 fails,
  single-process 4.01/4-core passes while 4.02/4.2 fails, and high-resolution
  4.000 cores passes without anomaly;
  multi-process tree discovery and multi-thread CPU advancement are tested,
  and the prior anchored-window short-interval artifact regression remains
  green.
- **RSS peak naming fixed:** `full_round_peak_rss_bytes` is now the per-round
  peak of `memory.current` samples; container-lifetime kernel `memory.peak` is
  reported separately as `cumulative_memory_peak_bytes` and never used as the
  per-round peak or for measurement budgets.
- **Summary completeness:** `summary.txt` `request_flow` lines now include
  `unscheduled=%d`.
- **Docs/log references:** replaced stale pre-review pass-after citations with
  regenerated rereview logs and corrected remaining pre-T160 wording.
- **Integrated T161 merged:** fetched and merged `origin/integration/s13`
  (`8fb4e16`, T161 shared issuance trust lock, migration `0024`, T161 docs/
  tests) into the T160 branch at merge commit
  `b789e974af93438348c5ac363372bd0351fccd94`, preserving both T161 section/
  caveats and T160 staged-profile/evidence content. Full suite including the
  0024 migration/fixture/T161 tests and race loadtest package passed.

Third re-review fix (post-`a4779dc`): the USER_HZ fallback tolerance is now
scaled by the number of independently quantized process counters carried in
`resourceSample` metadata (`counterCount`/`resolutionNanos`, propagated from
tree discovery through `collectProcTree`/`sampleComponent`), and the fallback
reads only `/proc/<pid>/stat` ticks inside the weighted timestamp window
(RSS/`statm` is collected beforehand); dead `readCgroupCPUQuota` was removed.
Regression tests validate a 2-process `mode=proc` tree at 1.02 cores over 1s
passes at a 1-core budget/cap while 1.03 fails, single-process 4.01/4 passes
while 4.02 fails, high-resolution boundary accounting still passes, and
`readProcTreeTickSnapshot` reports the live per-process counter count.
Post-fix `/data` smoke PASS at commit `418e1ec3ec703ef42ab7cf86ab6dabd39500998b`:
`/data/sshca-loadtest/evidence/t160-thirdreview-smoke-20261219T094338Z`
(`report.json` SHA-256
`de2e4d509b3133cb27a663ec928cf0b2cd6ab77477393df894fcb744b9cf584e`,
`summary.txt` `b042e3570bab9ea4ba9ba8680880f9e69c82d3a492ffbbbfbc9a4b555afcfe84`,
`round-1/archive.json` `f85c381d6046592f01c29f706151d4607e24d96b1027fe7c499ef93267cdff05`):
750/750 legal, 0 5xx, audit 2,000/2,000 verified, resources PASS/no anomalies,
flow `unscheduled=0`/`dropped=0`/`dispatch_timeout=0`, cleanup PASS.

Validation at merged commit `b789e974af93438348c5ac363372bd0351fccd94`:

| Profile | Result | Evidence directory on `/data/sshca-loadtest/evidence/` | `report.json` SHA-256 | `summary.txt` SHA-256 | `round-1/archive.json` SHA-256 |
|---|---|---|---|---|---|
| `smoke` | **PASS** | `t160-rereview-smoke-20261219T092537Z` | `f820869002e24971623095b4b4773eaed45cd1baa71420e941ee7b6f9bee8c2a` | `31cdc4f3e5c182137cf1404f77ad01de9d1f4e48f5e6ad67428974f8a4a6d867` | `8814a0802462aa03b24bd68a44918a7899f38ffa6269ebd8cd92adf47e84921c` |
| `stage0-5k` | **FAIL (latency findings only)** | `t160-rereview-stage0-5k-20261219T092629Z` | `683e2c35b360aa115c113ef2d00af5f40ea64984ccb5e375f4928abfba33a1f5` | `911ad3e7cf78c9932f6755d8238526f728a2848216d469706dbf20f3eeff15de` | `0bc8eff86d7d7e8992d19cc83e186ab863af88d1bcda10fb56d2b38a591e746c` |

- `smoke`: 750/750 legal, 0 5xx, audit 2,000/2,000 verified, resources PASS
  with high-resolution raw CPU peaks (Postgres tolerance ~1e-6, CA/mocks/
  harness ~1e-9), per-round full-round RSS and separate cumulative memory peak
  fields, flow `unscheduled=0`/`dropped=0`/`dispatch_timeout=0`, cleanup PASS
  (container/workdir removed, 0 leftovers, free ~39.7 GB).
- `stage0-5k`: 1 round (30 s warmup / 120 s measure): legal success 1.0
  (29,974/29,974; 26 post-window completions excluded), 0 5xx, throughput
  249.78 req/s, audit 1,245.83 events/s, audit measurement 300 batches/
  150,000 events sent=accepted with export verified, resources PASS with no
  sampling anomalies (Postgres raw peak 3.83/4 cores, CA 2.14/4, harness
  1.02/2; measurement RSS Postgres 821 MiB, CA 118 MiB, harness 156 MiB;
  per-round full-round RSS and cumulative memory peaks reported separately),
  cleanup PASS. **Findings:** interactive p95/p99 311.11/736.77 ms
  (>250/500), audit p95/p99 605.12/1,216.90 ms (>500/1,000). This is a
  latency-only FAIL on this run (no harness/drop/anomaly/audit errors); the
  earlier single-round PASS at `55b29b7` remains a separate evidence point,
  not a waiver. Another host container (`sshca-t162-fix-pg`) was present
  during this validation; the reference environment requires an idle host,
  but the result is recorded unchanged as a historical T160 diagnostic; T164
  official S0→S1→S2 acceptance later PASSED on 2026-12-27 on merged `c4d574e` /
  `contract-v1.5.3` (see the T164 official section below).
- Full/race/contract tests after merge: `SSHCA_TEST_DATABASE_URL=...
  scripts/agent-test.sh ./...` PASS; `-race -count=5 ./internal/loadtest/...`
  PASS (`253.1s`); `SSHCA_CONTRACT_DIR=... scripts/agent-test.sh` with the
  isolated database PASS; fail-before temporary probes remain documented
  above and the final pass-after targeted/E2E log is
  `/tmp/opencode/t160-rereview-pass-after.log`.

#### T157 remediation evidence on `/data` (commit `37c663ab26186b8f07a000c73e041f890e91f3cd`)

Host: 12 vCPU (allowed `0-7,9-12`), 8192 MiB RAM, swap 0, `meets_reference=true`;
storage: `/data` is the 40 GiB ZFS tuned local volume (`rpool/apps/subvol-131-disk-0`),
not the baseline reference ext4 local SSD; recorded as a storage-environment
deviation without changing profiles, budgets or thresholds. Local non-CI
defaults used `/data/sshca-loadtest/work/<profile>.XXXXXX` and
`/data/sshca-loadtest/evidence/<profile>-<stamp>`.

| Profile | Result | Evidence directory on `/data/sshca-loadtest/evidence/` | `report.json` SHA-256 | `summary.txt` SHA-256 | `round-1/archive.json` SHA-256 |
|---|---|---|---|---|---|
| `smoke` | **PASS** | `smoke-20261219T022313Z` | `e0b54366352207ae981248721e56d77882bd247b1539e785cbc455f013aebe3b` | `a5c681fbd96f3277d0be1288b3eb4411dff210a8285fddd59378c0603fb6520b` | `6c7394d49356c552adfe49d59200223576bf55e618c2a00135ed07c68af24ad1` |
| `ci` | **PASS** | `ci-20261219T022354Z` | `4211f5def4103bbc3752bff14b0a70093a69247c859915ee08eea1bf14276f22` | `3e51af3fe694f61a05e4a8abfab6ad18d4d805d13fa3c3a1f8b54080a36cecac` | `c00a178b2e94218200b2c4360b3eb1c290e4cb6f1ed05027b9315a7fc315e54e` |
| `full` (3 rounds) | **FAIL (0/3 rounds)** | `full-20261219T023151Z` | `b7128d2a85a5089af440369fe61881cbd8f9f786bf5abafcd0f0462ff9afee6b` | `3f9ec08c95454dba47aee73bedf54f7aba3e5e0225f87edae17bfe1987c36cb2` | `ae32f9812e0aeb40d1533fec7176731228389eadeeb2383a6372c9da145bd2b5` |

- `smoke`: 750/750 legal, 0 5xx, interactive p50/p95/p99 1.56/23.92/27.49 ms,
  audit p95/p99 10.95/11.84 ms, audit 2,000/2,000 accepted verified, resources
  and cleanup PASS, `/data` temp 28,797 B, total local peak 66,609,858 B.
- `ci`: 29,983 measured legal requests (18 legal post-window drained/excluded),
  success 1.000000, throughput 249.86 req/s (target ≥247.50), audit 187,500
  accepted unique verified (1,247.92 events/s, target ≥1,237.50), interactive
  p50/p95/p99 10.56/169.45/399.56 ms, audit p95/p99 274.41/681.85 ms, ETag
  304/200 8197/8197 and 4870/4870 with bundle-1→bundle-2 change PASS; resources
  PASS (Postgres 3.99/4 cores, CA 2.39/4, harness 1.27/2, mocks 0.19/1; PG
  data+WAL 1.62 GB/2 GiB, temp 959 KB/512 MiB, total 1.63 GB/2.5 GiB, free
  42.4 GB), cleanup PASS.
- **`full` FAIL 0/3 on tuned `/data`.** Each round measured 300 s at the fixed
  1,000 req/s + 5,000 audit events/s profile; thresholds unchanged:
  - R1: success 0.8297 (247,913/298,786 legal), 826.38 req/s, audit 4,993.33
    events/s, interactive p95/p99 2,276/3,836 ms, audit p95/p99 2,061/2,892 ms,
    audit accepted 1,797,500/1,800,000 (5 receipt errors, 2,500 events/5 batches
    missing, export incomplete). Resources FAIL: reported CA peak 8.507/4,
    harness 2.344/2, Postgres data+WAL 7.74 GB/4 GiB, total 7.75 GB/5 GiB.
  - R2: success 0.8078 (241,321/298,727), 803.77 req/s, audit 4,882.82
    events/s, interactive p95/p99 2,480/4,790 ms, audit p95/p99 2,239/3,877 ms,
    accepted 1,793,500/1,800,000 (13 receipt errors, 6,000 events/12 batches
    missing). Resources FAIL: PG 4.242/4, harness 2.121/2, storage 7.73 GB/4
    GiB and 7.74 GB/5 GiB.
  - R3: success 0.8225 (245,491/298,461), 818.30 req/s, audit 4,848.33
    events/s, interactive p95/p99 2,430/4,161 ms, audit p95/p99 2,097/3,221 ms,
    accepted 1,771,500/1,791,000 (57 receipt errors, 19,000 events/38 batches
    missing). Resources FAIL: PG 5.510/4, CA 4.584/4, mocks 1.306/1, harness
    2.871/2, storage 7.64 GB/4 GiB and 7.65 GB/5 GiB.
  - Round report hashes: `round-1/report.json`
    `ae32f9812e0aeb40d1533fec7176731228389eadeeb2383a6372c9da145bd2b5`,
    `round-2/report.json`
    `84e77aac43e4f3ae4149ec202e99fa7c0678e091b41a46a5da5329c0d2a2298a`,
    `round-3/report.json`
    `370cee800f20cd2a28bceb45f9e2f1ddd4b76711949576caa0cb61f7f6e99e4d`;
    archives `round-1/archive.json`
    `fd82628d69188691d36c779ec61424f632e379562354bd265454f04a4a52feb9`,
    `round-2/archive.json`
    `23db1ba83305aa9925071104708f773807c6e00f67cf5ea6ec08689ff62c2cb4`,
    `round-3/archive.json`
    `1bdf8653bb31df4e540908dd80f5c1e9e75b93f9802bfb320235a8418f4f92a7`.
  - Failure pattern and residual blockers: all non-mutating GET endpoints
    remained legal (p95 ~290–600 ms) while `POST /v1/certificates` (auto-sign
    create) and `POST /v1/approvals/{id}/decision` timed out/canceled
    (~5 s client deadline; status 0, no 5xx), producing `mark request
    issued/failed: context canceled` and `scheduler_queue_full` warmup failures;
    Postgres logs show transactions queued on `audit_chain ... FOR UPDATE` and
    canceled during the audit-batch/outbox-link critical section. At 5,000
    audit events/s the 4-CPU CA and 4-CPU Postgres budgets saturate (audit
    batch requests p50 ~0.9 s), starving the serialized outbox chain linker that
    mutation transactions wait on, so legal success/latency/throughput and audit
    batch delivery fail. Separately, full-round Postgres data+WAL peaked
    ~7.6–7.7 GB against the 4 GiB budget (after cleanup DB size drops to
    ~90 MB) and `/data` ZFS checkpoints during each 15–38-minute export/verify
    phase logged 445–618 s write time per ~1.1 GB, far outside the reference
    ext4 SSD behavior. Cleanup passed every round (container/workdir removed,
    0 leftover processes, local staging removed, vacuum/checkpoint, evidence
    retained on `/data`); this historical full profile run is **not** a baseline
    pass and the performance baseline was NOT met at that time; later
    T171/T172 fixes and T164 official S0→S1→S2 PASS on 2026-12-27 on merged
    `c4d574e` / `contract-v1.5.3` superseded it for the staged target, while
    legacy 200k `full` remains non-blocking and is not claimed passed.

#### T157 final branch smoke/CI evidence at merge HEAD `7349d0d` (contract-v1.5.2 pin)

After merging T159's `contract-v1.5.2` pin sync into the T157 branch, smoke and
the pre-T160 CI profile were rerun on `/data` at commit
`7349d0df289696bf8f0eea24a8f14501b6d1ae0c`:

| Profile | Result | Evidence directory on `/data/sshca-loadtest/evidence/` | `report.json` SHA-256 | `summary.txt` SHA-256 |
|---|---|---|---|---|
| `smoke` | **PASS** | `t157-smoke-7349d0d` | `31a320497d08c96ca6af3db7012b8c2f2f01723b737124b876bd5b277df8970b` | `6b9835705205fbe395619ce4c1fa2283c2f6bddd51b01702fbd985d99d8a596e` |
| `ci` (pre-T160 200k/batch250 profile) | **PASS** | `t157-ci-7349d0d` | `18777ce1916ef70d03b09fc72f71b2295f8f3bb2da36ffc288807729eee94318` | `1d0b9b92878aadf0d91a34213c4ceb93a81c5beb7b7f7f15bb6b6899746ebd73` |

- `smoke`: 750/750 legal, 0 5xx, interactive p50/p95/p99 1.55/48.06/59.22 ms,
  audit p95/p99 21.10/22.67 ms, audit 2,000/2,000 accepted/export verified,
  resources/cleanup PASS.
- `ci` (historical pre-T160 profile set at that commit; T160 has since aligned
  `ci` to the contract-v1.5.2 50k/batch-500 profile, so this is not a 50k
  profile or staged-capacity pass): 29,999 requests / 29,999 legal, 0 5xx, 249.99 req/s
  (target ≥247.50), audit 187,500 accepted unique verified (1,250.00 events/s),
  interactive p50/p95/p99 14.62/226.41/445.94 ms, audit p95/p99 326.99/533.04
  ms, ETag 304/200 8197/8197 and 4870/4870 with bundle-1→bundle-2 change PASS,
  resources PASS (Postgres 4.00/4, CA 2.43/4, harness 1.82/2, mocks 0.18/1;
  PG data+WAL 1.62 GB/2 GiB, temp 959 KB/512 MiB, total 1.63 GB/2.5 GiB), cleanup
  PASS. This is not a contract-v1.5.2 staged-profile or full-profile capacity
  pass; T164 official S0→S1→S2 acceptance later PASSED on 2026-12-27 on merged
  `c4d574e` / `contract-v1.5.3` (see the T164 official section below).

Historical pre-review artifacts (superseded by the reviewed runs below; kept
for traceability):

- Pre-review smoke at `5c92cfa5b9ff5830e8d81ad6f6f9b55720dff917`:
  `T154-smoke/report.json` (SHA-256
  `66baf908ed7e325b4e63cbfa598b6d7540f3a341b03e60010dc564f093d85ffd`)
  reported PASS under the then-current smoke assertions (p95 1,237.7 ms was
  reported but smoke does not enforce §4 latency gates).
- Historical CI-scale at `5a558276e9e634b533bdf862f1ecc76df91993dc`:
  `T154-ci/report.json` (SHA-256
  `a2ef0cb27d08c59481df4464ce7cd4185c16229acd3a7d9ee5ba4fb2bcedbf41`)
  **FAIL** — legal success 0.1337 (4,010/30,001), HTTP throughput 33.42 req/s
  (target ≥247.50), audit 56.25 events/s (target ≥1,237.50), interactive p95
  5,026.6 ms, harness peak CPU 2.671 cores over the 2.0-core budget, audit
  accepted 16,250/66,500 events (missing 49,750, export incomplete). These are
  the observed threshold-failure deviations recorded in the report; the report
  does not evidence host contention (earlier notes that attributed this report
  to `5c92cfa` and asserted contention are corrected).

Post-review reviewed evidence on NAS:

- `T154-smoke-review-20261216T145346Z/report.json` — commit
  `f35f60b4dba093ec47f6b37e03e11e364ab3be83`, smoke PASS, SHA-256
  `7df0d0e385c3caf00925328c54a90d0e1cc20eff4ae35c9ccf04cbc4fff9dcd8`.
- `T154-smoke-ci-review-20261216T145444Z/report.json` — commit
  `f35f60b4dba093ec47f6b37e03e11e364ab3be83`, smoke PASS, SHA-256
  `eae604c8e0bd8a3598eed9b02b80ba814278ed528090aed2314b301b4bdec35d`.
- `T154-smoke-review-postmerge-20261216T150754Z/report.json` — merge HEAD
  `008347b43c2f756c0d89ffb7966d16a392b42bf0`, smoke PASS, SHA-256
  `3fa6c8fd0ca1ed697148c83d60824adff943929ff0e840a334520a82732b1808`;
  `round-1/archive.json` SHA-256
  `fa52141f361836898cd3e97b936a30f9b00fdc3c445f5c534a871b2ab8bf251b`.
- `T154-ci-review-20261216T145552Z/report.json` — commit
  `f35f60b4dba093ec47f6b37e03e11e364ab3be83`, CI-scale **FAIL**, SHA-256
  `b2ff8a0b6375ff30af6ad43190c7e83cc4e0a7b0924307e7dbcbbc1caef46fd2`:
  legal success 0.1658 (4,827/29,117), HTTP throughput 40.23 req/s (target
  ≥247.50), audit 125.00 events/s (target ≥1,237.50), interactive p95
  5,005.1 ms, audit accepted 29,750/68,750 events (missing 37,750, export
  incomplete), harness peak CPU 2.354 cores over the 2.0-core budget, cleanup
  PASS. This is a threshold failure (the report records reference hardware
  with no hardware deviations); it is not a baseline pass.
- Historical release full-profile note: T154/T156 had not produced a passing
  full profile; the T157 full profile above ran 3 rounds on `/data` and FAILED
  0/3. Under contract-v1.5.3 the current staged target is S2 50k (profiles
  aligned by T160, budgets by T169) and T164 official S0→S1→S2 acceptance
  PASSED on 2026-12-27 on merged `c4d574e` / `contract-v1.5.3`; legacy S4 200k
  full is a non-blocking stretch and is not claimed passed. Historical failure
  evidence above is retained for traceability only and must not be cited as a
  current capacity-pass result.

### T163 audit/idempotency storage compaction and range export state

T163 (`wuyuzaddd/ssh-ca-center#183`, S13-fix-7) reduces audit/request storage
and WAL amplification without changing the frozen wire API/Schema, export
JSONL/header/manifest/sidecar format, chain `Record_Hash` preimage,
purge-anchor/head semantics or offline verification. It adds migration
`0026_s13_audit_storage_compaction.sql` (immutable; `0025` remains unused):

- **Compact internal payload storage:** new `audit_events` rows store the
  event payload in `payload_compact` with `payload_encoding` (raw DEFLATE or
  raw bytes) instead of JSONB; `audit_batches` canonical bytes and
  `idempotency_keys` response bodies use the same compact representation.
  Legacy JSONB/bytea columns remain readable/fallback-compatible for mixed
  versions, and `postgres.BackfillAuditStorage` idempotently compacts existing
  rows after migrations (interrupted runs resume atomically per batch; an
  old-schema/legacy row can still be read and exported). On a pre-0026 schema,
  reads/claims/marks/purge/export for CA and device-batch rows, idempotency
  reads and the deferred linker/`BackfillAuditChain` paths (schema 0019–0024
  with `append_seq` but no 0026 objects) use legacy payload/column branches
  without touching 0026 columns/range tables; writes return the explicit
  `postgres.ErrAuditStorageMigrationRequired` ("run Migrate") error instead of
  raw missing-column failures. `audit_event_tombstones` and the high-frequency
  `audit_events` hash text columns were deliberately kept in their existing
  representation because legacy/mixed-version SQL inserts and the tombstone
  path are not hot-storage bottlenecks; the compact payload/idempotency/batch
  columns give the measured reduction. Wire/export projection decodes either
  encoding to identical bytes, and `BackfillAuditChain`/linker hashes
  unchanged.
- **Export state ranges:** `audit_export_ranges` holds one row per device
  batch or contiguous CA/legacy range with `PENDING|PUBLISHED|FAILED`,
  `published_at`, attempts/backoff/error. `MarkAuditExportPublished`/
  `MarkAuditExportFailed` update or split one range row instead of issuing
  per-event `audit_events` UPDATEs; `ClaimPendingAuditExport` still claims
  exactly one complete batch or bounded contiguous CA unit, preserves
  partial-batch safety (`Problem`), retry/backoff and concurrency (advisory
  lock); purge walks contiguous published ranges, writes the same tombstones
  and advances the same anchor/head. Legacy rows not yet in the ledger are
  materialized from the old outbox columns (and `GetAuditEvent` derives logical
  state), keeping mixed-version/pre-0026 read/export paths workable. Direct
  public `Store` claim/mark mutations self-wrap in one transaction and share
  the `audit_export` advisory lock, so concurrent/cancelled/failed direct calls
  roll back range splits instead of orphaning rows; lock-and-get helpers on
  pre-0026 schemas also self-wrap their lock+read fallback. The unused
  `audit_events_batch_idx` was dropped (claim/purge use chain ranges and the
  range ledger's batch index); primary key, unique partial `chain_seq` and the
  unlinked partial index remain.
- **PG tuning/durability:** `scripts/loadtest.sh`'s PG tune block now sets
  `fsync=on`, `full_page_writes=on`, `synchronous_commit=on` explicitly and
  tightened staged `max_wal_size` 2GB→1GB / `min_wal_size` 512MB→256MB (CI
  1GB→768MB / 256MB→192MB) after compact row measurements, keeping durability
  fully synchronous and thresholds unchanged.
- **Migration/rollback:** `scripts/upgrade-rollback-smoke.sh` verifies latest
  `0026`, converts compact rows back via `ca-admin storage-legacy`, reverts
  the schema to `0018`, then runs real forward migrations through `0026` with
  compact/range backfill assertions and backup restore/rollback. Go migration
  integration tests cover `0018→0026` backfill, legacy/mixed-version writes,
  idempotent migration, conversion/forward cycle, and fail-closed chain
  checks.
- **Tests:** `internal/store/postgres/t163_audit_storage_compaction_integration_test.go`
  covers live compact bytes/event (real Postgres relation/index sizes),
  zero `audit_events` row updates/dead tuples during export, migration/
  backfill/mixed-version/rollback/offline export equivalence, compact
  idempotency replay/conflict/legacy fallback, and concurrent export/linker/
  purge; existing T57/T58/T60/T61/T65/T121/T135/T153/T157/T162/T165 tests were
  updated only for the new internal storage/state representation and remain
  green (including legacy schema 0018 fallback).

**T163 measurement evidence (single-round/partial; not S2 acceptance — T164 official S0→S1→S2 acceptance later PASSED on 2026-12-27 on merged `c4d574e` / `contract-v1.5.3`):**

- **Single-round harness on `/data` (`stage2-50k --rounds 1`, report recorded
  on top of base `6baf6733` working tree):** evidence
  `/data/sshca-loadtest/evidence/stage2-50k-20261219T114344Z/report.json`
  SHA-256 `cbb0028937c85527a1b5857f1bbabd2efc3b06e422a8034a3ed396ba0362c71a`
  (summary `efe86818…`), `round-1/archive.json` SHA-256
  `3185978ae2825ba76338b094cd4c7cb940de195892495c50f2fa5abcca50a675`.
  Result **FAIL** on capacity/measurement assertions: success 0.067626,
  65.4 req/s, audit 85.7 events/s, interactive p95 8,550.96 ms and audit p95
  8,196.84 ms, `DISPATCH_TIMEOUT` 121,532, 2,551 audit receipt errors; CA raw
  CPU 4.59/4 (cap 4), Postgres 5.99/4, harness 3.75/2 cores. Storage stayed
  inside budget: Postgres data+WAL peak **1,073,156,907 B** (1.073 GB < 4 GiB),
  temp **4,291,734 B** (<1 GiB), total 1,077,448,641 B (<5 GiB), cleanup PASS
  (container/workdir removed, 0 leftover processes, free 39.18 GB). This is a
  failed partial single round, not a performance pass. Its `chain_head_seq`
  was 184,134 `audit_events` rows at measurement end — **not** 184k accepted
  device audit events: `receipt_accepted` was 36,000 total device events
  (27,000 measurement + 9,000 warmup of 1,584,500 sent), and the remaining
  rows were CA-originated audit events from the ~293k HTTP requests and
  pending/auth traffic.
- **Direct S2-relevant load on `/data` (1.5M device + 100k CA audit events):**
  evidence `/data/sshca-loadtest/evidence/t163-direct-1.5m-20261219T115656Z/`
  `report.json` SHA-256
  `c6a092c84a8082a62300c5adf808d7bb2176c1605cda09e0bc6ecbf4cc4fc230`,
  `table_sizes.txt` `4958094f35dd1512607665876e789e13fde3b698f0da642165882e807677510f`,
  `db_stats.txt` `11234ef8fd248d8d4c1dd8d5e2a30ee6e8287a1ba5bf7e23d3fef2c0dccd5222`,
  `postgres.log` `90989f2da1d2d682f80d4abe4202a2cb2e6a325d68a181abf6b8b730469033e6`.
  The same stage-profile PG tune (`max_wal_size=1GB`, `min_wal_size=256MB`,
  `fsync=on`, `full_page_writes=on`, `synchronous_commit=on`,
  `wal_compression=zstd`, `autovacuum=off`) was used; 50k devices, 90k
  certificate requests and 120k compact idempotency rows approximated S2
  auxiliary storage. All 1.6M events were ingested and linked in 383.4 s
  (4,173 events/s direct repository path). Post-ingest Postgres data directory
  (heap/index/TOAST + WAL) was **3,926,985,941 B = 3.657 GiB < 4 GiB**, with
  `pg_wal` at its 1 GiB `max_wal_size` cap; `pg_database_size` 2,829,745,175 B.
  `audit_events` = 2,560,335,872 B total for 1.6M rows (heap 2,368,962,560 B,
  indexes 190,758,912 B; 1.6M live + 1.6M dead tuples, one deferred-linker
  UPDATE per row; summed live row `pg_column_size` 1,244,778,233 B ≈ 778 B/event
  live vs compact payload average 470 B); `audit_batches` 118,398,976 B,
  `audit_export_ranges` 802,816 B (3001 ranges), so audit tables ≈ 1,674.7
  B/event including linker dead copies. WAL generated 4,168,843,959 B
  (≈2.61 KB/event including requests/idempotency/linker/full page writes),
  wal_fpi 173,991; 8 forced checkpoints totaling 277,109 ms write / 8,661 ms
  sync on `/data` ZFS. The WORM export was started (124 files written before
  stopping the direct exporter because per-file fsync on ZFS was slow) and
  `audit_events.n_tup_upd` stayed at exactly 1,600,000 (one per linked row,
  **zero** export row updates; range ledger updates only). Temp staging stayed
  well under 1 GiB; container/workdir were removed and evidence retained.
  This is direct-load storage/WAL evidence, not an HTTP capacity or 3-round S2
  acceptance run. No threshold or durability setting was relaxed.
- **Fail-before/pass-after probe:** a temporary non-committed copy of the
  pre-T163 commit (`6baf6733`, exported to `/tmp/opencode/t163-base` and
  removed afterward) ran a temporary non-committed `t163_base_probe_test.go`
  against an isolated temp Postgres database; log
  `/tmp/opencode/t163-fail-before.log` measured **2,356.2 B/event** storage and
  **2,020 export row UPDATEs / 2,020 new dead tuples**. The committed
  regression test measures compact live storage **803 B/event** and zero
  `audit_events` UPDATEs/dead-tuple changes during export (probe trigger count
  0 + unchanged tuple/xmin fingerprint).
- **Direct-load provenance:** the 1.6M-event direct measurement used a
  temporary non-committed `cmd/t163-measure` harness (deleted before commit)
  against an isolated temp Postgres container on `/data`; the retained
  evidence `report.json` was compiled from captured psql/du/pg_stat/log
  outputs after stopping the exporter mid-export (it does not claim a full
  direct WORM export), while the committed integration tests cover export
  equivalence, no-row-update behavior and migration paths.
- **Test commands/evidence:** `SSHCA_TEST_DATABASE_URL=<isolated temp PG>
  scripts/agent-test.sh ./...` PASS (log
  `/tmp/opencode/t163-review2-agent-test.log`); Postgres verbose integration
  116 PASS / 0 SKIP / 0 FAIL
  (`/tmp/opencode/t163-review2-postgres-verbose.log`); `go test -race
  -count=5 ./internal/store/postgres` targeted T163/T162 concurrency/export/
  purge/linker tests PASS (`/tmp/opencode/t163-review2-race-count5.log`) and
  `-race -count=5 ./internal/worm ./internal/audit` PASS
  (`/tmp/opencode/t163-review1-race-worm-audit.log`);
  `gofmt`/`go vet`/`bash -n` green via the wrapper; first-review fixes add
  schema-0018 device-batch/idempotency/export tests, direct-Store
  concurrency/cancellation/failure atomicity tests, actual drop-0026
  rollback/re-Migrate and mid-failure BackfillAuditStorage resume tests,
  bounded/trailing-data/expansion-bomb decoder tests, `storage-legacy`
  dry-run/conversion tests, and schema-0019–0024 unlinked-row
  linker/backfill/export/claim/purge legacy-path coverage. `scripts/upgrade-rollback-smoke.sh`
  was updated for 0026/`storage-legacy`/0018→0026 assertions but could not be
  executed locally because the Docker Compose build could not download Go
  modules (proxy timeout); its migration/fixture SQL is covered by the new Go
  integration test and `deploy/compose` asset tests. This T163 measurement is a
  historical partial result; no S2/S3/S4 pass is claimed by T163. T164 official
  S0→S1→S2 acceptance later PASSED on 2026-12-27 on merged `c4d574e` /
  `contract-v1.5.3` (see the T164 official section below); S3 remains unrun
  and S4 is non-blocking.



### T166 S0 latency regression, linker ordering and export hotspots (S13-fix-10)

T166 (`wuyuzaddd/ssh-ca-center#186`) diagnosed the S0 `stage0-5k` regression
after the T160 baseline PASS (`55b29b7`) and fixed the code hotspots while
preserving `contract-v1.5.2` thresholds/profiles, the frozen `contract-v1.5.0`
wire/API/Schema, export JSONL/manifest/sidecar format, chain hashes,
idempotency semantics, durability (`synchronous_commit=on`, `fsync=on`,
`full_page_writes=on`) and immutable migration `0026` (no new migration).

- **Isolated A/B/bisect evidence (fixed S0 profile, only idle `sshca-pg`,
  `/data/sshca-loadtest/work` empty, 12 vCPU/8 GiB/no-swap local ZFS `/data`,
  all runs recorded including failures):**
  - Candidate `7753370` (merged T163): C1
    `/data/sshca-loadtest/evidence/t166-repro-stage0-5k-20261220T022426Z`
    FAIL `LATENCY_AUDIT_P95` only (audit p95 662.10 ms, p99 820.72; interactive
    p95/p99 94.77/185.46; throughput 249.94 req/s; report SHA-256
    `61425bb32c4214a6e4651b3c218aef0e541ac4ad1e13b86ceb6558a9649b5dab`).
    C2 `t166-candidate-stage0-5k-20261220T023940Z` FAIL audit p95 714.98,
    interactive p99 627.21 and `AUDIT_EXPORT` (batch `2a033907-…` not
    contiguous in chain; report SHA-256 `11621906259192ae36cd7a5da9a5444b179a0c71b5a2506b27cfcf05bb5e3b32`).
    P1 diagnostic profile `t166-profile-stage0-5k-20261220T025348Z` FAIL audit
    p95 649.85 plus the same batch-contiguity export failure (report SHA-256
    `0ee0e69f924d36c007ab4a230fdb747fcdfb3d32841541fdff638261fce2fd10`).
  - Baseline `55b29b7` B1
    `/data/sshca-loadtest/evidence/t166-baseline-stage0-5k-20261220T023257Z`
    PASS (interactive p95/p99 187.53/439.51 ms, audit 461.27/771.70 ms,
    throughput 249.82 req/s; report SHA-256
    `0da5ce86d3ae7d4515d503f6acd30b6f2ed25feff4c9328e979ae765819efdf2`).
    B2 `t166-baseline-stage0-5k-20261220T024739Z` FAIL under a transient host
    stall (230 TLS handshake device-cert DB lookups hit the CA 2 s auth
    timeout at 02:49:41–42, 300 failed, interactive p99 3277 ms; report SHA-256
    `cbbc8d2569ea200a57d155e64cca430427a428a69ce08aa972b7527949740038`);
    recorded honestly, not waived as a threshold change.
- **Profile and root causes (temporary uncommitted pprof + pg_stat_statements
  diagnostics; exact temporary changes and hashes recorded in the issue/logs;
  no debug endpoint or GUC change shipped):**
  - Temporary CA CPU profile (170 s, 261.77 CPU-s): T163 compact
    `encodeCompactValue` on `flate.DefaultCompression` took 59.91 s (22.89%;
    `appendAuditBatch` 33.66, `buildStoredAuditArrays` 9.26, idempotency
    response 9.23, canonical batch 6.09) on the audit request/linker path;
    linker fetch decode + `PrepareEvent` took 20.53 s. The 500-event payload
    compression tail was p90 74 ms / p95 94 ms in a timing breakdown, and
    `sync.Pool` writer eviction on GC recreated ~0.8 MiB compressor tables on
    the hot path.
  - Temporary PG stats showed `materializeLegacyAuditExportRanges`'s existence
    check using a stale empty-table Seq Scan of `audit_events` on every
    claim/mark (1,499 calls, 214.2 s exec time, 56.6 M shared blocks), and the
    T162 harness `Store` starting a second background linker against the CA
    (6,479 chain-head lock attempts vs 4,972 updates/retries, 210,989
    `audit_events` updates/dead tuples).
  - T162's deferred linker bounded fetch could split one device batch across
    chain extensions when a lower-`append_seq` transaction committed between
    `LIMIT 1000` passes, producing a non-contiguous batch that export correctly
    refused (C2/P1).
- **Minimal fixes (`b7f575d` + `85fa8bb` + `fd6f478` + `553fc6a`):**
  - Compact `flate.BestSpeed` (still encoding 1 DEFLATE; readers/backfill and
    byte-compatible export unchanged), bounded channel writer/reader recycling
    instead of GC-cleared `sync.Pool`, single-slice output without the extra
    bytes.Buffer copy, and deterministic parallel compression of a 500-event
    batch payload; new rows insert `export_tracked=true` to avoid legacy
    partial-index churn.
  - `postgres.OpenWithoutBackgroundLinker` / `loadtest.OpenHarnessStore`: the
    external harness handle starts no competing chain writer and queues no
    hints/notifications (inert); its chain waits/exports only poll the
    database while the CA service's linker/periodic sweep links pending rows
    (production `Open`/CA behavior unchanged).
  - Full ordered linker fetch uses `LIMIT+1` and trims a trailing incomplete
    `append_seq` group so device batches always link atomically/contiguously;
    bounded-fetch `more` stops drain without redundant empty scans; coalescing
    window 5 ms to 250 ms reduces link commits/chain-head/WAL pressure; normal
    writes pass exact committed event IDs as whole transaction groups so the
    linker fetches notified rows by primary-key lookup instead of scanning the
    partial unlinked index across linked history (periodic sweep remains
    recovery); link UPDATE returns post-update legacy export columns in the
    same statement (removing a second per-link SELECT).
  - Hinted linking is order-safe and live (`553fc6a`): notified rows are
    read by primary key (`ORDER BY event_id` so the planner uses
    `audit_events_pkey`), sorted in Go by `(append_seq, append_pos, event_id)`,
    and checked inside the link transaction by a bounded `EXISTS` query against
    the partial unlinked index for any visible pending row with
    `append_seq <= max_hinted_append_seq` not in the hinted set. A conflict, or
    any link error, requeues the whole hint groups at the queue front, sets a
    sticky `forceFull` drain flag, and routes through full ordered fetch until
    the drain completes without error; startup, plain notifications/waiters,
    and the 1 s periodic sweep also force full ordered fetch, so continuous
    hints can neither starve older rows nor place newer rows ahead of older
    visible rows. Whole-group trimming still applies to full/fallback fetches;
    fully linked stale hint groups are dropped.
  - `materializeLegacyAuditExportRanges` forces the partial index-only plan for
    its existence query inside the transaction and restores the caller's
    setting before returning (self-wraps if called outside a tx).
  - `audit.PrepareEventPreferred` reuses the canonical REQUEST_RECEIVED fast
    parser when the stored payload matches its exact shape and row envelope,
    falling back to the generic projector otherwise (unit-tested byte/hash
    equivalence). It is used by the background linker pending-row scan;
    backfill still calls `PrepareEvent`.
- **Committed regression tests:**
  - `internal/store/postgres/t166_s0_latency_regression_test.go`:
    `TestIntegrationT166LinkerFetchSkipsLinkedHistory` (EXPLAIN ANALYZE
    BUFFERS on the hinted PK query over 1,500 linked rows: primary-key lookup
    only, ≤30 shared blocks, ≤1 actual row, plus real hinted link),
    `TestT166CompactEncodingMatchesBestSpeedAndReadsDefaultStreams`
    (deterministic BestSpeed byte stream equality, independent flate decode,
    store decode of both new BestSpeed and legacy DefaultCompression streams),
    `TestT166CompactDeterministicEncodingAndFallbacks` (empty/raw fallback and
    repeated deterministic encoding), `BenchmarkT166CompactPayloadEncode`,
    batch contiguity across fetch limit/late commit, drain-stop, whole-group
    trim and hint group/requeue unit tests.
  - `internal/store/postgres/t166_linker_hints_test.go`:
    `TestIntegrationT166HintLinkerPriorsOlderVisibleRows` (continuous newer
    notifications cannot starve an older pending row),
    `TestIntegrationT166HintFailureRequeuesAndForcesFullOrder` (injected link
    failure preserves/requeues hint groups and recovery orders a late
    lower-`append_seq` new hint behind older rows),
    `TestIntegrationT166HintLinkerConcurrentCommitNotifyOrder` (older committed
    row whose NotifyIDs was preempted links before a newer hinted row;
    reverse-ordered notifications normalize to append_seq order),
    `TestIntegrationT166HintFallbackPreservesWholeBatchGroup` (hint conflict
    falls back to bounded full fetch and keeps a 500-row batch contiguous).
  - `internal/loadtest/store_integration_test.go`:
    `TestIntegrationT166HarnessStoreDoesNotStartBackgroundLinker` (harness
    store leaves a durable outbox row unlinked, its wait only polls/times out,
    and an external CA-style `postgres.Open` linker then links it).
  - `internal/audit/t166_preferred_test.go`: prepared-event fast-path JSON/hash
    equivalence and generic fallback.
- **TDD/fail-before/pass-after evidence (clean-tree provenance; the earlier
  draft `t166-fail-before.log`/`t166-compact-fail-before.log` came from
  modified trees and are superseded, not cited as baseline):**
  - Clean base `77533700d1187fb332d14a2c47ff83423e453b11` plus test-only probe
    patch `/tmp/opencode/t166/review/base-7753370-testprobe.patch` SHA-256
    `b0a17052bdd2f50f52cb46c4ed92a477e403eda7e10941b4ecbc8c7eb1a5978c`
    (probe file hashes `0fb3c02ae4a6ef50f18a79a1ff4d22337a4e8ca3399036a6a0bd3b2ac0167232`
    and `46c8e773d0df3aef4a9bd3878e05d151e46650330572d9527b5a12f89c281fe7`):
    commands `SSHCA_TEST_DATABASE_URL=<isolated temp PG> go test -count=1 -v
    ./internal/store/postgres -run '^TestT166ReviewProbe'` and the same for
    `./internal/loadtest`; log
    `/tmp/opencode/t166/review/base-7753370-testprobe.log` SHA-256
    `229f3b026f2185b58f3b8645dd2c4b5e0c97f80e5e786767e3e4a07309dc58bc`:
    all four probes FAIL on base — compact output 110 bytes ≠ BestSpeed 128
    bytes, full pending fetch 151 shared blocks >30 over 1,500 linked rows,
    batch chain range `[801,1301]` spans 501 positions for 500 rows, and base
    harness `OpenStore` links the outbox row to `chain_seq=1`.
  - Previous T166 review HEAD `2ee9bddcd870f0fb5c325d94473bc544bf8fb2f7` plus
    test-only probe patch
    `/tmp/opencode/t166/review/prev-2ee9bdd-testprobe.patch` SHA-256
    `099759f8f4d0f32e3f5f256a7bb318d87b8f914ad52241731378bc55ce474d2d`
    (probe file hash `b115696920659375f894806a8a0b06ebb5aa0a408065f11460e561aeffba277b`);
    command `SSHCA_TEST_DATABASE_URL=<isolated temp PG> go test -count=1 -v
    ./internal/store/postgres -run '^TestT166ReviewProbe'`; log
    `/tmp/opencode/t166/review/prev-2ee9bdd-testprobe.log` SHA-256
    `76e71bd26f90af4bbb000cd42cb8e785622eb19f09dc91631d67b921b507d08c`:
    both HARD-1 probes FAIL — older visible row `chain_seq=0` while newer
    hinted row `chain_seq=1`, and failed link left hint groups `0` instead of
    requeued `1`.
  - Final pass-after commands/log
    `/tmp/opencode/t166/review/pass-after-553fc6a.log` SHA-256
    `9ffcbc6293fb4065487e909e8163259f5675aefa1f4051784aeb0d5ef7952b6c`:
    all T166 store tests and harness test PASS; benchmark
    `BenchmarkT166CompactPayloadEncode-12` 13,539 ns/op, 408 B/op, 2 allocs/op
    (100x). On the tree committed as `553fc6a`, full `SSHCA_TEST_DATABASE_URL=<isolated temp PG>
    scripts/agent-test.sh ./...` PASS, `SKIP_LINES=0`, log
    `/tmp/opencode/t166/review/agent-test.log` SHA-256
    `128456f2b56dc467272ccba8f77807e0fcc8f0ae1f3e7a68d94186b8062e75ef`.
    Verbose full Postgres package: `127 PASS / 0 SKIP / 0 FAIL` log
    `/tmp/opencode/t166/review/postgres-verbose.log` SHA-256
    `2129b1627bfbcc737f3dcf5b352001b4739802696188d2cd9bde13fda3f4df39`. Race `-race -count=5` on targeted
    `internal/store/postgres` (`T166|T162|T163|T165|Compact`),
    `internal/audit`, `internal/loadtest` unit (including harness test), plus
    loadtest E2E `-race -count=1` PASS; log
    `/tmp/opencode/t166/review/race.log` SHA-256 `d513e8b027c392a8849547f1cc95d07791fa437c641bc3cfd4a7bb60edefbd1e`.
- **Final committed-HEAD isolated S0 (`553fc6ae41f8dd9403c1f0e76d4cb17f93ca0dc0`,
  contract-v1.5.2):** **PASS** on
  `/data/sshca-loadtest/evidence/t166-review-final-stage0-5k-20261220T060314Z`
  (`report.json` SHA-256
  `f2ccf08c6f545869793d6d3c7f87e1c2c43327581f8072f1f5f8e8a4fc45e251`;
  `summary.txt` `df13d3de04d312704b049828cc6e60bec8aae120a106bee268c92ff0b67d9f60`;
  `round-1/archive.json` `f47480ad7bec889c24c47bfd88a587f2366c6e91b0c15fa65c264a8e49576b25`;
  `round-1/report.json` `54a76b5bcc43a6a1da32c1c4f653a7073222e675d10c57c4995362fe4c4851c0`;
  report `git_commit` = `553fc6ae41f8dd9403c1f0e76d4cb17f93ca0dc0`, `passed=true`,
  `findings=null`): 29,996/29,996 measurement requests legal, 0 failed/5xx,
  success 1.0, throughput 249.97 req/s, warmup 7,500/7,500 legal with 0 failed
  (post-window 4 legal excluded), audit 1,250.00 events/s (187,500 accepted
  unique, 0 duplicates/rejected/errors; export_verified true, 751 files;
  measurement 150,000/150,000 accepted/exported), ETag 304 8,280/8,280 and
  200 4,920/4,920 with controlled bundle change, interactive p50/p95/p99
  13.10/105.83/205.05 ms, audit p50/p95/p99 179.43/497.70/661.17 ms; component
  measurement peaks PG 3.62/4 CPU & 906,997,760 B/3 GiB RSS, CA 2.77/4 &
  122,122,240 B/1.5 GiB, mocks 0.19/1 & 27,144,192 B/0.5 GiB, harness 0.90/2 &
  124,194,816 B/1.5 GiB; storage PG data+WAL 944,968,461 B/4 GiB, temp
  969,936 B/1 GiB, total 945,938,397 B/5 GiB, free 37,258,133,504 B; cleanup
  PASS (vacuum/checkpoint/local stage removed, db 418,167,831→11,312,151 B,
  container/workdir removed, leftover processes 0). Isolation before/after:
  only idle `sshca-pg`, `/data/sshca-loadtest/work` empty, worktree clean at
  `553fc6a`; snapshots
  `/data/sshca-loadtest/evidence/t166-diag/t166-review-final-s0-553fc6a/{before,after}.txt`
  SHA-256 `dc34b60ab84cb06d4e7e28e751b16971fdea00ddffeba6d933d4d2701289902c` /
  `302d78169e40a731551fc2fbb5399649c290299dc9efc5e57a5c32a16ada2172`.
  No warmup/measurement failures. Historical T166 S0 result; T164 official
  S0→S1→S2 acceptance later PASSED on 2026-12-27 on merged `c4d574e` /
  `contract-v1.5.3` (see the T164 official section below); S3 was not run and
  S3/S4 are not claimed passed.
- **CI compose-smoke follow-up and coalescing-window evaluation:** the
  `compose-smoke` upgrade/rollback job failed in `verify_audit_dir pre`
  (`ca-audit-export: chain head is seq=2 ... want seq=1`) because
  `POST /v1/certificates` returns 202 after committing the durable outbox row
  while the asynchronous background linker (250 ms coalescing window) had not
  yet advanced `audit_chain`; the smoke snapshotted seq=1 and then exported/
  verified seq=2. `scripts/upgrade-rollback-smoke.sh` now waits up to 30 s
  after each schema-0026 certificate request (pre and post) for
  `SELECT count(*) FROM audit_events WHERE chain_seq = 0` to reach 0, failing
  clearly on timeout with the remaining count, before `capture_state`/export/
  verify; the pre-0018 fixture restore needs no wait. Script assets tests and
  deployment/Compose docs were updated; local full
  `SSHCA_CONTRACT_DIR=<contract-v1.5.2> scripts/upgrade-rollback-smoke.sh`
  PASS log `/tmp/opencode/t166/review/compose-smoke-local.log` SHA-256
  `207449553dc52e9c2a8e8a3619f56d3ffe855e2f93aebda4790ba1587060209a`.
  `defaultAuditLinkWindow` stays 250 ms: the unchanged CA code S0 on `553fc6a`
  PASSES with audit p95/p99 497.70/661.17 ms, PG peak 3.62/4 CPU, CA 2.77/4,
  storage 945,938,397 B and cleanup PASS; lowering to 25–50 ms would multiply
  background link transactions/fsync/lock/WAL cycles 5–10× without shortening
  the async HTTP 202 request path, while the bounded wait now makes smoke
  freshness explicit. No thresholds/profiles changed; only the smoke script,
  asset tests and docs changed after `553fc6a`, so that S0 evidence remains the
  final CA-code S0 result.

### T169 contract-v1.5.3 harness alignment and checkpoint/audit-tail diagnosis (S13-fix-13)

T169 (`wuyuzaddd/ssh-ca-center#189`) aligns the CA harness with
`contract-v1.5.3` and records evidence-driven R3 checkpoint/audit-tail
diagnosis without changing thresholds, load parameters, durability, wire/API/
Schema, or the production `FindExistingAuditEvents` query/indexes/migrations
(no migration `0027`). Implemented changes:

- **Budgets/reference environment:** `internal/loadtest/profile.go` component
  budgets are Postgres 4 CPU/3.5 GiB RSS (`7<<29` = 3,758,096,384 B), CA 4
  CPU/1.5 GiB, mocks 1 CPU/0.5 GiB, harness 2 CPU/1.5 GiB; staged S0–S4/full
  storage budgets are Postgres data+WAL ≤6 GiB (`6<<30` =
  6,442,450,944 B), temp ≤1 GiB, local peak ≤7 GiB (`7<<30` = 7,516,192,768 B),
  free reserve ≥2 GiB. CI 50k remains Postgres ≤2 GiB/temp ≤0.5 GiB and PR
  smoke local peak ≤0.5 GiB; `smoke`/`ci`/staged/full parameters, rounds,
  warmup/duration and thresholds are unchanged. `resources.go` reference
  constants are the T167 VM 16 vCPU/16384 MiB/no swap; deviations are recorded
  and never relax thresholds.
- **Postgres container/tuning:** `scripts/loadtest.sh` enforces
  `--memory=3328m --memory-swap=3328m` (3.25 GiB = 3,489,660,928 B cap, no
  swap, a 256 MiB margin below the unchanged contract 3.5 GiB RSS budget
  because the first T169 VM diagnostic with a 3584m cap measured cgroup v2
  memory.current 3,758,264,320 B > 3,758,096,384 B by 167,936 B of reclaimable
  cache/accounting slack) with the 4-CPU quota/cpuset unchanged; staged
  S0–S4/full PG tune sets
  `max_wal_size=2GB`/`min_wal_size=256MB` (smoke 256MB/64MB and CI
  768MB/192MB unchanged) while keeping `fsync=on`, `full_page_writes=on`,
  `synchronous_commit=on`, `wal_compression=zstd`, `shared_buffers=2GB` and
  `effective_cache_size=6GB` explicit. Script regression tests assert these
  args/values and durability flags and run in `scripts/agent-test.sh` and
  `policy-ci.yml`.
- **Local path matrix + metadata:** `scripts/loadtest_storage.py` validates
  local storage before directory creation. Local ext2/ext3/ext4 (VM reference
  root, e.g. `/home/wyz/trial`) and local zfs (legacy `/data/sshca-loadtest`
  root that must already exist and be writable, or explicit `/data/...`) are
  accepted without false off-volume warnings (reference/local roots are marked
  `off_reference=false`; only work/evidence on a different local device carry
  off-reference notes); `/var/tmp` (including symlink resolution),
  NAS/SMB/network, tmpfs/overlay/fuse/other filesystems, missing/unwritable
  roots or targets, and symlinks to forbidden paths fail closed. Explicit
  `--workdir`/`--evidence-dir` targets must exist, follow the same matrix,
  contain no child symlinks (recursive no-follow check rejects e.g.
  `postgres-data`, `logs`, `round-*` links), and are accepted on a different
  local filesystem/device than the reference root with an off-reference note
  in `report.notes`/metadata. CI mode keeps the runner temp/workspace behavior
  and repo `loadtest-evidence/` default (no local filesystem validation); a CI
  probe failure records `probe_file_removed=false` conservatively. A local
  probe/metadata-write failure cleans up newly created default
  workdir/evidence/logs directories while leaving explicit dirs untouched.
  The helper writes `$EVID/storage-environment.json` with resolved paths,
  filesystems/devices, free bytes at start, cleaned-up 4 KiB fsync p50/p95 and
  64 MiB sequential write/fdatasync probe; the runner adds the additive
  `storage_environment` field to report schema 1.1 and strictly validates
  metadata (`schema_version=1`, mode, path/filesystem fields, free-byte fields,
  local validated/root/probe success or conservative CI probe-error state),
  failing closed on malformed metadata. Notes are read with a failing command
  substitution and off-reference helper notes reach `report.notes` through the
  existing `ca-loadtest finalize --note` path.
- **R3 regression/diagnostic support:** added
  `internal/store/postgres/t169_checkpoint_audit_tail_integration_test.go`,
  which exercises `FindExistingAuditEvents` classification and
  `AuditService.IngestBatch` dedup (hot + tombstone + fresh IDs, 500-ID/500-
  event batches, mixed conflict rollback) under concurrent `CHECKPOINT` and
  dirty-buffer updates with bounded 4 s contexts (below the 5 s client
  deadline) over repeated rounds. The production query/index/migrations are
  unchanged. Local test pass is diagnostic/regression support, not a VM
  capacity result.

**T164 VM trial static log analysis (not a fix claim):** the diagnostic VM
trial evidence is
`/data/sshca-loadtest/evidence/t164-vm-trial-20261220T080453Z/` (`stage-report-S2.md`
SHA-256 `6f1e530f27a88455d47806421190fc3d5d3fd11769c4893d9a8356c2f0055332`;
`stage2-50k/report.json` SHA-256
`1d411d6949ea007a83dbe6e59432020b133e61e141794a110615c445f52f2fa3`;
`stage2-50k/logs/postgres.log` SHA-256
`20320d6224be00e24b833beec2939ad0387a71ce364764b42945fddf892bc4dd`).
Under the then-current T164 trial harness (contract-v1.5.2 budgets: 1GB WAL/
3 GiB RSS/4 GiB storage), S2 rounds 1–3 peaked at Postgres data+WAL
`5,010,455,765`/`5,016,575,189`/`5,022,194,901 B` (>4 GiB), round 2 PG RSS
`3,221,229,568 B` (+4,096 B over 3 GiB), and round 3 had one
`POST /v1/audit/events` timeout `5,004.8 ms`, receipt accepted 1,499,500 vs
1,500,000 sent, missing batch `14398e2a-80ba-4fbf-9337-ff3ecb99a63c` and
`export_verified=false`. Parsing the trial `postgres.log` finds 33 WAL-triggered
checkpoints over the run with median start interval ~41.2 s and average WAL
distance ~540,000 kB (~540 MB, max 541,761 kB); checkpoint `write` averaged
49.1 s and reached `184.866 s`. The 08:44:49.445 UTC canceled
`FindExistingAuditEvents` statement occurred inside checkpoint
08:44:34.275–08:45:09.191 UTC (`write=34.830 s`, `distance=540,548 kB`), right
after the audit receipt timeout. This supports checkpoint/IO tail contention
as the leading hypothesis only; the two T169 non-official VM diagnostics below
recorded 2GB WAL checkpoint reduction, storage peaks, the fresh data-vs-`pg_wal`
split and the fresh-ID `FindExistingAuditEvents` query plan/`EXPLAIN (ANALYZE,
BUFFERS)` evidence. T171 subsequently confirmed and fixed the stale cached
generic `Seq Scan on audit_events` plan as the `FindExistingAuditEvents`
timeout cause (see T171 below); R3's separate ~7 s global all-endpoint stall
remains a separate environment event not fixed or isolated by T171. T164
`wuyuzaddd/ssh-ca-center#184`'s official S0→S1→S2 3-round rerun/stage report
was the sole acceptance gate; it PASSED on 2026-12-27 on merged `c4d574e` /
`contract-v1.5.3` (see the T164 official section below).

**T169 first VM diagnostic result (non-official `stage2-50k --rounds 1` on
commit `e54f085`, contract-v1.5.3, 2026-12-20):** host evidence
`/data/sshca-loadtest/evidence/t169-vm-diag-stage2-50k-20261220T113944Z`
(VM `/home/wyz/trial/evidence/t169-diag-stage2-50k-20261220T113944Z`; hashes
verified against its `SHA256SUMS`: `report.json` SHA-256
`8a97188c4dc1f2322f618267811e47a20ad8ff87be68bb2d51da93ace4c8d71b`,
`summary.txt` `85a3e11ca049550e5bfaea65ab291b6112355765325530ea9de1f41c66255f62`,
`logs/postgres.log` `5ca72baf921e8f70552d1cd14d5ad39dbf63e043a0bdb261be133178cec78e1b`,
`storage-environment.json` `3c0ccb5c506ea6a00ebe757a984329d2a529d822b94dc3390138a9793133bddb`,
`round-1/report.json` `2dc40b84bbdcb0c278c9b4d1c5bd3045b752c3bdde1141c8d5ed2264a5ff0b02`,
`round-1/archive.json` `af1355bff6364854ecc3b9be1071dc9f624e8d4522bde429826613c0748418ae`).
All non-RSS assertions passed: 299,997/299,997 legal requests, success
1.000000, 0 failed/5xx, 999.99 req/s; interactive p50/p95/p99
3.83/14.76/24.82 ms; audit p95/p99 55.32/78.56 ms; audit 1,800,000 sent =
accepted unique with 0 duplicates/rejected/errors, 5,000 events/s,
`export_verified=true` (7,201 files); ETag 304/200 82,800/82,800 and
49,200/49,200 violations=0; cleanup PASS; storage Postgres data+WAL
6,104,800,469 B ≤6,442,450,944 B, temp 9,256,026 B ≤1 GiB, local total
6,114,056,495 B ≤7,516,192,768 B, free 69,891,174,400 B ≥2 GiB; 5 WAL
checkpoints (~1.097 GB distance each, write 75–222 s) versus the old 1 GB/
33-checkpoint trial; zero audit timeouts/loss. **The only finding was
`RESOURCE_BUDGET`:** Postgres measurement-window peak cgroup v2
`memory.current` 3,758,264,320 B vs budget 3,758,096,384 B (+167,936 B /
~164 KiB), although container `memory.max` from `--memory=3584m` was exactly
3,758,096,384 B. Cgroup v2 `memory.current` can include reclaimable page cache/
accounting slack above `memory.max`; capping the container exactly at the
contract budget therefore produces a boundary overrun (same class as T164's
3 GiB +4,096 B). Follow-up change: lower the container cap to `--memory=3328m
--memory-swap=3328m` (3.25 GiB, 3328 MiB = 3,489,660,928 B, 256 MiB below the
unchanged 3.5 GiB contract budget, no-swap preserved) while the profile
`PostgresRSSBytes` budget stays 3,758,096,384 B and thresholds/load/durability
are unchanged. This diagnostic is **not** official staged acceptance; T164's
official S0→S1→S2 3-round rerun was subsequently required and PASSED on
2026-12-27 on merged `c4d574e` / `contract-v1.5.3` (see the T164 official
section below). A second VM diagnostic after the 3328m cap change was then run and is recorded
next.

**T169 second VM diagnostic result (non-official `stage2-50k --rounds 1` on
commit `804b19275c79ca798976d5ad92d93d7d9b1ba3d7`, contract-v1.5.3,
2026-12-20):** **PASS all assertions** (`passed: true`, no findings, 300 s
measurement, `--rounds 1` override). Host evidence
`/data/sshca-loadtest/evidence/t169-vm-diag2-stage2-50k-20261220T120016Z/`
(16-file `SHA256SUMS` verified; full WORM retained on VM
`/home/wyz/trial/evidence/t169-diag2-stage2-50k-20261220T120016Z/`; hashes:
`report.json` `1e7a5e717d87646a08c47a116266f7ffea4a277b0eab02330ff8b9c118c5747b`,
`summary.txt` `3144a50361182959ebbb5d7bbb6725c723a43ba8f5c6b77535b50bc1c1f9b25f`,
`storage-environment.json` `430a67e49aaea1a58500493f91b53260afa76d7ebd6028eccef07254551d26c2`,
`logs/postgres.log` `d8219e7517ddb7a8a2f3f1907224ecc7b887c5b006056053058ee0ae59591d40`,
`round-1/report.json` `f74961be40d89e60d29790410e3ff65d1f8ec5d5dbd60af131910b764985eab9`,
`round-1/archive.json` `69ebd97da138858d3ed9629636d276b58f4546dfe90ebe37f7adf23f8c15d88f`,
`meta/monitor.log` `ad31ad143599adc04db2a4de801af361fadbc4665c3a7e01ef82a3610f384e6f`).
Environment: 16 vCPU, 15,961 MiB RAM (recorded memory deviation vs 16,384 MiB
reference; thresholds unchanged), swap 0, local ext2/ext3 root
`/home/wyz/trial`, storage metadata validated/`off_reference=false` with no
off-reference notes; IO probe fsync4k p50/p95/max 0.1468/0.4931/1.1803 ms,
64 MiB sequential 588.152 MiB/s, probe removed. Latency/throughput/audit:
interactive p50/p95/p99 **3.73/15.17/24.41 ms** (n=296,999), audit p50/p95/p99
**35.72/54.01/72.57 ms** (n=3,000), HTTP **999.997 req/s**, audit **5,000
events/s**, 299,999 requests, 0 failed/5xx, success **1.0**; ETag 304
82,800/82,800 and 200 49,200/49,200 violations=0 with first200/next304 change;
audit sent **1,800,000** = accepted **1,800,000** (duplicates/rejected/errors
0; measurement 1,500,000 sent=accepted=exported), `export_verified=true`
(7,201 files); cleanup PASS (container/workdir removed, 0 leftover,
vacuum/checkpoint/local stage removed, DB 3,925,105,687→29,760,535 B).
Resources with `--memory=3328m --memory-swap=3328m` (`memory.max`
3,489,660,928 B): PG measurement-window peak cgroup `memory.current`
**3,489,697,792 B** / budget **3,758,096,384 B** (cap +36,864 B accounting
slack; headroom 268,398,592 B ≈256 MiB/7.14%), full-round peak same,
cumulative 3,489,992,704 B, OOM/restart false; CA 122,175,488/1,610,612,736 B,
mocks 26,656,768/536,870,912 B, harness 423,682,048 measurement / 752,242,688
full-round peak of 1,610,612,736 B; CPU PG 2.53/4, CA 1.80/4, mocks 0.11/1,
harness 0.41/2. Storage: PG data+WAL peak **6,096,469,205 B** / 6,442,450,944 B
(headroom 345,981,739 B ≈330.0 MiB/5.37%); split `pg_wal` directory
2,147,500,032 B (`waldir` 2,147,483,648 B = `max_wal_size=2GB`/2 GiB) + base
directory 3,947,967,044 B, `pg_database_size` 3,925,105,687 B, `audit_events`
total 3,240,919,040 B (table 2,992,128,000 + index 248,029,184 B); temp
9,256,002 B / 1 GiB; total local peak 6,105,725,207 B / 7,516,192,768 B; free
at start 72,090,251,264 B, end storage sample 65,424,748,544 B, cleanup free
67,626,078,208 B. Checkpoints: **5 WAL checkpoints** over the run (distance
1,091,854–1,098,093 kB ≈1.09 GB; write 75.234–208.880 s; sync 0.003–0.093 s);
measurement window 12:01:29.598–12:06:29.598 UTC had 3 complete checkpoints
(12:01:53–12:03:11, 12:03:20–12:04:37, 12:04:46–12:06:01) plus the next
starting 12:06:10; versus T164's old 1 GB WAL/33 checkpoints (~540 MB/41 s
interval), 2 GB doubled distance/interval and roughly halved frequency; zero
audit timeout/loss in this diagnostic. Fresh 500-UUID `FindExistingAuditEvents`
production-shape lookup was captured in 83 monitor samples; 81 planned
`Index Only Scan using audit_events_pkey`, rows=0, Heap Fetches=0 (the
earliest two during startup used Seq Scan/Bitmap Heap Scan), with execution
median 5.033 ms / max 8.168 ms (all-sample median 5.032 ms) and 63 of the 81
Index Only samples running while the checkpointer showed `Timeout:
CheckpointWriteDelay`. The first diagnostic's separate existing-ID lookup had
heap fetches and 2.383–112.016 ms (not the production fresh-ID shape). This is
a single-round non-official diagnostic taken before T171; T171 later confirmed
the stale cached generic `Seq Scan on audit_events` plan as the
`FindExistingAuditEvents` timeout root cause (see T171 below), while R3's
separate global stall remains an environment event not fixed by T171.
**T164 `wuyuzaddd/ssh-ca-center#184`'s official S0→S1→S2 3-round
rerun/stage report was the sole acceptance gate; it PASSED on 2026-12-27 on
merged `c4d574e` / `contract-v1.5.3` (see the T164 official section below;
S2 3/3 rounds PASS).**

**T169 local verification (logs under `/tmp/opencode/T169-logs/`, not
committed):** fail-before on clean base `a91f970`/`contract-v1.5.3` with the
final test files showed the old 3 GiB RSS/4 GiB PG/5 GiB local budgets
(`fail-before-profile.log`), old container `--memory=3g`/staged
`max_wal_size=1GB` config and wiring (`fail-before-script.log`: 7 tests, 4
expected failures) and missing local storage helper (`fail-before-storage.log`:
10 tests, 10 expected errors) failing as expected; the new
`TestIntegrationT169CheckpointAuditTailDedupClassification` passed on that
base as well because the production query/index is intentionally unchanged
(`fail-before-r3-integration.log`, diagnostic not a fake regression). Fresh
pass-after on this tree: `pass-after-full-agent-test.log` (`scripts/agent-test.sh
-count=1 ./...` PASS, zero cached packages, 10 storage + 7 script tests PASS),
`pass-after-postgres-verbose.log` (198 PASS / 0 SKIP / 0 FAIL),
`pass-after-r3-verbose-race-count3.log` (`-race -count=3` PASS, 0 errors/
timeouts, completed checkpoints overlapped), `pass-after-race-loadtest-count5.log`
(`-race -count=5 ./internal/loadtest/...` PASS),
`pass-after-scripts-syntax-python.log` (`bash -n`, `py_compile`, 10 storage
tests + 7 script tests PASS) and `pass-after-contract-pin.log`
(`contract-v1.5.3` PASS). The 3328m cap follow-up verification logs are
`t169-cap3328-script-tests.log`, `t169-cap3328-agent-test-loadtest.log` and
`t169-cap3328-contract-pin.log` under the same logs directory. No thresholds/
load params/durability weakened.

**Status:** T169's historical single-round diagnostics are preserved above;
T171 later confirmed the stale cached generic `Seq Scan on audit_events` plan
of `FindExistingAuditEvents` as the query-timeout root cause and fixed it (see
the T171 section below), while R3's separate ~7 s global stall remains a
separate environment event. T164
(https://github.com/wuyuzaddd/ssh-ca-center/issues/184) official S0→S1→S2
(3-round) rerun and stage report were the sole acceptance gate; T164 official
staged acceptance PASSED on 2026-12-27 on merged `c4d574e` / `contract-v1.5.3`
(see the T164 official section below; this T169 section retains its at-time
status). Both T169
non-official single-round VM diagnostics are complete: the first passed
latency/throughput/audit/ETag/storage/cleanup with no audit timeout/loss but
failed only the Postgres RSS boundary from a 3.5 GiB cgroup cap; T169 lowered
the container cap to 3.25 GiB (3328m) under the unchanged 3.5 GiB budget, and
the second diagnostic on `804b192` passed all assertions with PG peak
3,489,697,792 B < 3,758,096,384 B, storage peak 6,096,469,205 B <
6,442,450,944 B with recorded split/headroom, 5 WAL checkpoints, zero audit
timeout/loss and fresh-ID primary-key-only query plan evidence. T169 provides
the aligned harness, path/storage metadata, script/regression tests and
diagnosis record; because diag2 is a single-round `--rounds 1` diagnostic taken
before T171, the official T164 3-round rerun was required after T171/T172
fixed-code VM validation; it PASSED on 2026-12-27 on merged `c4d574e` /
`contract-v1.5.3` (see the T164 official section below), without relaxing
thresholds or durability.

### T171 audit lookup plan-cache fix (S13-fix-15)

T171 (`wuyuzaddd/ssh-ca-center#191` on branch `fix/t171-audit-plan-cache`,
base `integration/s13` `2d3e70b`) fixes the `FindExistingAuditEvents`
execution mode only; no schema, migration, index, wire/API, threshold,
durability or T169 budget changes are made, and no T169 budget is reverted.

- **Confirmed root cause:** `internal/store/postgres/audit_batches.go`
  `FindExistingAuditEvents` called `b.q.Query(ctx, sql, eventIDs)` under pgx's
  default `QueryExecModeCacheStatement` (named prepared statement). With
  PostgreSQL `plan_cache_mode=auto`, after 5 custom-plan executions PostgreSQL
  builds a generic plan from the current statistics. At each round start the
  harness truncates `audit_events` and runs `VACUUM (ANALYZE)` on the empty
  table (`autovacuum=off`), so a connection first used then can build and cache
  a generic **`Seq Scan on audit_events`** plan; the named statement/plan stays
  cached as the table grows to ~1.5M rows/~3 GiB during the round, so that one
  pooled connection scans the whole table per audit lookup while other
  connections plan fresh `Index Only Scan using audit_events_pkey`. Local
  controlled reproduction in `sshca-pg` (temp table `t171_repro`, primary key
  `event_id`, empty `VACUUM ANALYZE`, `PREPARE q(uuid[])` target SQL, 6 empty
  executions -> `pg_prepared_statements` `generic_plans=1 custom_plans=5`;
  insert 300,000 rows without `ANALYZE`) measured **`Seq Scan` 1,589.5 ms**
  versus ~ms `Index Only Scan`.
- **Observed failure attribution:** T164 official S2 on `2d3e70b` /
  `contract-v1.5.3` had round 2 `POST /v1/audit/events` timeout `4,998.99 ms`
  with the PostgreSQL log canceling `FindExistingAuditEvents` during
  checkpoint (batch `e4c79f8b-...`, 500 events lost, `export_verified=false`),
  and round 3 another `FindExistingAuditEvents` cancel at `05:00:00.612` UTC
  during checkpoint plus a separate ~7 s global all-endpoint stall (mock-idp
  log gap and CA `context canceled`; not fixed by this query change and its
  environment cause remains unisolated). T171's 3-round stage2 diagnostic
  monitor (`report.json` SHA-256
  `a7061f9e96f9316c1347563c55859bd1d8aac1a669f0c6072ea338a59d9aa7a7`,
  `monitor.log` SHA-256
  `52906550e9dc23ed27955a7fd24fce3e414bd11ddaf9a2312e8e14047ee325ef`)
  showed sustained multi-second lookups only on single backends **PID472**
  (R2, max 4.954 s, timeout 05:28:24.050) and **PID496** (R3, max 4.741 s,
  timeout 05:38:26.128), with active CPU alternating with
  `LWLock:BufferMapping`/`IO:DataFileRead`; other audit batches stayed fast
  (R2 p95 71.28 ms/1 timeout, R3 p95 60.72 ms/1 timeout) and cgroup CPU
  throttling/IO PSI were negligible. This is consistent with one connection
  caching the stale generic Seq Scan while others use the primary-key index.
- **Pre-fix `auto_explain` confirmation (captured 2026-12-27):** the
  pre-fix 2-round VM diagnostic (`auto_explain.log_min_duration=200 ms`,
  `log_analyze/buffers/timing/nested_statements=on`, code `2d3e70b` /
  `contract-v1.5.3`, copied `/home/wyz/trial/ca-t171ae`) captured the stale
  generic plan directly. Host evidence
  `/data/sshca-loadtest/evidence/t171-ae-aborted-stage2-50k-20261227T055404Z/`
  (`postgres-auto-explain.log` SHA-256
  `d4f21ea0f25b125c4b7c725363b8f5cc76b1bea3a1b6950d1fe8790563499094`,
  abort-generated `report.json` SHA-256
  `ac925d1597f0dbbf7c20ea781df4dc87b4403777ff75f8d632eeee240030e7ee`,
  `meta/console.log` SHA-256
  `af11d6b8499e1cb1f76a8754d02ea0592776a4e1c8e301129b93a7ef893972fb`,
  `meta/monitor.log` SHA-256
  `1183bc8071505048bba1d623c9c18c89c425b1252b7d8a44ad0c5aac12e80cbc`).
  Round 1 passed; round 2 lost one 500-event batch (`1,499,500/1,500,000`
  accepted) with PostgreSQL canceling `FindExistingAuditEvents` at
  `2026-12-27 06:09:31.971Z` (PID 152). `auto_explain` recorded PID 152
  `Seq Scan on audit_events (cost=0.00..1.47 rows=8 width=64)` taking
  `3,727.428 ms` with `Rows Removed by Filter: 1,142,902` (46 samples
  06:06:08.576–06:09:20.021Z, max 3,727.441 ms, `rows=0`). The same run also
  exposed additional stale generic plans not fixed by T171: PID 479
  `pendingAuditLinkFetchQuery` (`chain_seq = 0 ... LIMIT 1001`) had 543
  samples 06:08:06.762–06:35:21.909Z, max 6,698.4 ms, `Seq Scan on
  audit_events (cost=0.00..0.00 rows=1 width=324)` removing 1,588,462 rows
  instead of using partial index `audit_events_unlinked_idx`, keeping
  round-2 export blocked >23 min until the diagnostic was stopped (signal
  143); PID 477 `idempotency_keys` lookup had a 216.448 ms stale Seq Scan
  removing 103,989 rows despite `PRIMARY KEY (scope, idempotency_key)`.
  These systemic stale-plan findings are tracked in
  `wuyuzaddd/ssh-ca-center#192` (T172: pooled session
  `plan_cache_mode=force_custom_plan`; fixed-code 3-round VM diagnostic PASS
  recorded below in the T172 section, non-official). T164
  `wuyuzaddd/ssh-ca-center#184` official S0→S1→S2 rerun/stage report
  subsequently PASSED on 2026-12-27 on merged `c4d574e` / `contract-v1.5.3`
  (see T164 official section below); no S3/S4 acceptance is claimed.
- **Fix:** execute `FindExistingAuditEvents` per call with
  `pgx.QueryExecModeDescribeExec` (`b.q.Query(ctx, sql,
  pgx.QueryExecModeDescribeExec, eventIDs)`). It uses the unnamed prepared
  statement, leaves no named target statement in `pg_prepared_statements`, and
  plans freshly per call with the actual parameter array (500 UUIDs), avoiding
  the stale generic Seq Scan so the plan uses the primary-key index at
  production table scale (pre-fix auto_explain is recorded above; systemic
  T172 pooled-session custom-plan follow-up and its mandatory combined
  fixed-code 3-round VM diagnostic PASS are recorded below, non-official).
  This adds a second Describe/Execute round trip per audit batch; the combined
  fixed-code VM diagnostic measured audit p95/p99 and PostgreSQL CPU within
  budget (see T172 section); T164 official S0→S1→S2 acceptance subsequently
  PASSED on merged `c4d574e` (see T164 official section below). SQL text,
  `UNION ALL` tombstone
  branch, `audit.UUIDValueKey` classification maps, error wrapping and context
  cancellation semantics are unchanged.
- **Regression tests:** the new
  `internal/store/postgres/t171_audit_plan_cache_integration_test.go`
  `TestIntegrationT171AuditPlanCacheNoCachedStatement` opens a `max_conns=1`
  pool, reproduces the empty/truncated `VACUUM (ANALYZE)` state, runs 6
  sequential 500-fresh-UUID lookups (past PostgreSQL's 5-custom-plan
  threshold), and observes the same session with a `SimpleProtocol` query of
  `pg_prepared_statements` matching the target SQL: **fail-before on base
  `2d3e70b` shows 1 cached target statement; pass-after shows 0**. It then
  seeds one hot row and one tombstone, verifies uppercase/lowercase UUID keys,
  mixed 500-ID fresh/hot/tombstone classification, 1/10/500 parameter counts,
  malformed UUID error and context-canceled error, and cleans up.
  `TestIntegrationT171AuditPlanCacheSemanticsMaxConns64` verifies the default
  `max_conns=64` pool, exact `ErrAuditEventConflict` for uppercase hot and
  lowercase tombstone batches with no batch/event rows written, and fresh
  uppercase batch acceptance. Local fail-before/pass-after and verification logs
  are saved under `/tmp/opencode/T171-logs/` (not committed); these tests do
  not replace the fixed-code VM diagnostic or T164 official acceptance rerun.
  T172 (`wuyuzaddd/ssh-ca-center#192`) is the systemic follow-up for the
  additional stale generic plans exposed by the same pre-fix `auto_explain`
  run (see below).

### T172 pooled session custom-plan fix (S13-fix-16)

T172 (`wuyuzaddd/ssh-ca-center#192` on branch
`fix/t172-custom-plan-cache`, base `integration/s13` `bb887e0` with T171
merged) sets PostgreSQL session planning mode only; no SQL text, schema,
migration, index, wire/API, contract, threshold, budget, durability or T169
harness change is made, and T171's `FindExistingAuditEvents`
`pgx.QueryExecModeDescribeExec` fix remains unchanged.

- **Root cause and pre-fix evidence:** the same pre-fix `auto_explain` VM
  diagnostic recorded above
  (`/data/sshca-loadtest/evidence/t171-ae-aborted-stage2-50k-20261227T055404Z/`,
  `postgres-auto-explain.log` SHA-256
  `d4f21ea0f25b125c4b7c725363b8f5cc76b1bea3a1b6950d1fe8790563499094`,
  abort `report.json` SHA-256
  `ac925d1597f0dbbf7c20ea781df4dc87b4403777ff75f8d632eeee240030e7ee`,
  `meta/console.log` SHA-256
  `af11d6b8499e1cb1f76a8754d02ea0592776a4e1c8e301129b93a7ef893972fb`,
  `meta/monitor.log` SHA-256
  `1183bc8071505048bba1d623c9c18c89c425b1252b7d8a44ad0c5aac12e80cbc`)
  exposed two additional stale generic plans outside T171's target query:
  PID 479 `pendingAuditLinkFetchQuery` (`SELECT ... FROM audit_events WHERE
  chain_seq = 0 ORDER BY append_seq, append_pos, event_id LIMIT $1`, LIMIT
  parameter `1001`) had 543 samples 06:08:06.762–06:35:21.909Z, max
  `6,698.4 ms`, `Seq Scan on audit_events (cost=0.00..0.00 rows=1 width=324)`
  removing `1,588,462` rows while partial index `audit_events_unlinked_idx`
  existed; PID 477 idempotency lookup
  (`WHERE scope = $1 AND idempotency_key = $2`) took `216.448 ms` with a stale
  Seq Scan removing `103,989` rows despite
  `PRIMARY KEY (scope, idempotency_key)`. Both share the T171 root cause: pgx
  default `QueryExecModeCacheStatement` caches a named prepared statement, and
  PG `plan_cache_mode=auto` promotes it after 5 executions to a generic plan
  built on round-start empty/small-table `TRUNCATE` + `VACUUM ANALYZE`
  statistics; as the table grows without re-ANALYZE (autovacuum off) that
  generic Seq Scan stays cached on long-lived pooled sessions.
- **Local probe:** `/tmp/opencode/planprobe/main.go` copied as
  `/tmp/opencode/T172-logs/planprobe-main.go.txt` (SHA-256
  `b972deb33f66095fbb8ed47a5caa497a8716c4e0eb37a4fb00c462d2cfa00775`) against
  `sshca-pg` (pgx v5.7.2 / PostgreSQL 16), scratch table `t172_probe`
  (`PRIMARY KEY (k)`), 6 empty-table calls then 200,000 rows inserted without
  `ANALYZE`, produced `/tmp/opencode/T172-logs/local-plan-mode-probe.log`
  (SHA-256
  `69d8668d6f9f0a4d85c550b6ee2b5332eb904348d7dab0c910a9ea83d7f06fb8`):
  default `auto` -> `generic_plans=1 custom_plans=5`, lookup
  `145.604054 ms` in the saved log (stale generic Seq Scan; the earlier
  ticket probe observed ~139.88 ms); with `plan_cache_mode=force_custom_plan`
  -> `generic_plans=0 custom_plans=6`, same lookup `2.752805 ms` in the saved
  log (fresh custom index plan; earlier ticket probe ~2.46 ms; timings vary
  with host state while the plan counters/plan choice are deterministic).
- **Fix:** `internal/store/postgres/postgres.go` `openStore` sets
  `cfg.ConnConfig.RuntimeParams["plan_cache_mode"] = "force_custom_plan"`
  before `pgxpool.NewWithConfig`, so every pooled session created through
  `Open`, `OpenWithMaxConns` and `OpenWithoutBackgroundLinker` forces custom
  planning. pgx's named prepared statement cache is kept (no extra
  Parse/Describe round trip per query), and T171 `DescribeExec` remains in
  place for `FindExistingAuditEvents`. `cmd/ca-admin` pools are out of scope
  and unmodified (no hot service query was proven outside `openStore`); no
  T169 budget/threshold/durability setting is changed. Custom planning adds
  per-execution planning overhead on hot paths, so audit/interactive
  p95/p99, zero audit loss/timeout, PG CPU/RSS/storage and all budgets must be
  measured on VM before merge/T164.
- **Deterministic regression tests:** new
  `internal/store/postgres/t172_custom_plan_integration_test.go`:
  `TestIntegrationT172PooledSessionForceCustomPlan` uses package-internal
  `openStore(ctx, dsn, 1, false)` (no background linker, isolated from
  production rows) and scratch tables with autovacuum disabled mirroring the
  full production pending-link full-sweep select list (including
  `payload_compact`/`payload_encoding` and partial index `WHERE chain_seq = 0`)
  with representative pending rows, the full production idempotency select
  list (including `response_compact`/`response_encoding` and primary key
  `(scope, idempotency_key)`), and a representative request lookup with
  primary key. After empty-table
  `VACUUM (ANALYZE)` and 6 sequential executions, a same-session
  `SimpleProtocol` observer asserts `generic_plans=0` and `custom_plans>=6`
  for each target statement; it then inserts 60,000 rows per table without
  `ANALYZE`, re-runs each lookup, and asserts `EXPLAIN (FORMAT JSON) EXECUTE`
  uses the expected partial/primary-key indexes with no Seq Scan and keeps
  `generic_plans=0`. It also asserts the observer prepares no statement and
  that all scratch tables were dropped. `TestIntegrationT172PublicOpenPathsPlanCacheMode`
  verifies `SHOW plan_cache_mode = force_custom_plan` through `Open`,
  `OpenWithMaxConns` and `OpenWithoutBackgroundLinker`. Fail-before on base
  `bb887e0` without the RuntimeParams change reports `generic_plans=1
  custom_plans=5` and `SHOW plan_cache_mode = "auto"`; pass-after reports
  `generic_plans=0 custom_plans=6` (grown lookups `>=7`) and indexes
  `t172_pending_probe_unlinked_idx` / `t172_idempotency_probe_pkey` /
  `t172_request_probe_pkey`. Existing T171 tests remain unchanged and pass
  with `DescribeExec` + force_custom_plan together. Local fail-before/pass-after
  and verification logs (including the local probe) are under
  `/tmp/opencode/T172-logs/` (not committed).
- **Mandatory VM validation PASS (non-official, 2026-12-27):** without
  merging the T172 PR, the T172 branch build `c404bc8` on the T171-merged base
  `bb887e0` was deployed to VM `192.168.5.133` under `contract-v1.5.3` with
  the unmodified harness (`scripts/loadtest.sh --profile stage2-50k --rounds
  3`) on a quiet VM. Host compact evidence:
  `/data/sshca-loadtest/evidence/t172-vmdiag-stage2-50k-20261227T071654Z/`
  (full WORM round archives remain on VM); `report.json` SHA-256
  `9bf09b2dcc7cdd4a5d62a2a3208a4208265c75c4cf7c5bd8107329476f98a98c`,
  `summary.txt` `26372a94886bf33a04e3a60b209aecebb16fd4b19dc7c37903d08847de515ad4`,
  `console.log` `973b2a29ed5f995b923bb31b88263afacc6753fb999711e18d75591eedbfd70c`,
  `monitor.log` `39ae74974b1fdd42185f752c3cdb5c6550a2e9750efc0a6a4a22abaf90e26ceb`,
  `postgres.log` `f606cb74ee0831ba043beb943725dbdea04ab54c64dde4e4a923b5bb86590914`.
  All three rounds passed (`passed=true`, findings none): requests
  299,997/299,997/299,994 legal, 0 failed/5xx, success 1.0, throughput
  999.99/999.99/999.98 req/s, audit 5000 events/s; interactive p95/p99
  15.594/25.400, 17.364/27.553, 21.314/57.683 ms; audit p95/p99
  57.168/80.090, 59.510/83.636, 64.066/173.964 ms (R3 max 1,696.8/1,244.4 ms,
  still within thresholds); audit integrity 1,800,000 accepted/exported per
  round, zero timeouts/loss/duplicates/rejects/errors, `export_verified=true`,
  chain head seq 1,980,000; ETag 82,800/82,800 conditional 304 and
  49,200/49,200 unconditional 200 with 0 violations; PG peak RSS
  3,489,660,928/3,489,665,024/3,489,660,928 B < 3,758,096,384 B, PG CPU
  3.24/3.46/3.78 cores < 4.0 (R3 has only ~0.22 core headroom); storage PG
  data+WAL 6,093,937,877/6,090,849,493/6,088,080,597 B < 6,442,450,944 B,
  total 6,103,193,782/6,109,357,465/6,115,840,647 B < 7,516,192,768 B;
  cleanup/vacuum/checkpoint/local-stage removal all PASS. PG log had no
  statement cancels/timeouts; monitor showed no sustained multi-second query
  stalls (only setup COPY/ANALYZE, WALWrite commit waits max 1.186 s, brief
  IO:DataFileRead; monitor sampling did not capture the fast target query
  shapes, whose plans are verified separately below). Targeted plans captured each
  round at full table state (audit_events=1,980,000, idempotency_keys=144,000)
  with `plan_cache_mode=force_custom_plan`, 6 warmup EXECUTEs +
  `EXPLAIN (ANALYZE, BUFFERS)`: `generic_plans=0 custom_plans=7` for each;
  `FindExistingAuditEvents` shape used `Index Only Scan using
  audit_events_pkey` (1.015/1.184/1.310 ms), pending-link full-sweep shape
  used `Index Scan using audit_events_unlinked_idx` (10.607/11.411/11.399 ms),
  idempotency lookup used `Index Scan using idempotency_keys_pkey`
  (0.023/0.021/0.037 ms); plan file SHA-256
  `dfc78a78824c12810e07b270b5d6983d74dd3f8793817e30a0bf0512b4e4f1be`,
  `cc67eee1d658bbbf8e5d0f91fbe07a67e9b20e12375ff80fe7d23a5e18f2ddb3`,
  `920710a29d40c9e4303de4368c5e26b7b39b0a66735f890fe20cb9f729b82466`.
  This is a fixed-code VM diagnostic, not official staged acceptance; the
  subsequent T164 `wuyuzaddd/ssh-ca-center#184` official S0→S1→S2 3-round
  rerun PASSED on merged `c4d574e` (see the T164 official section below); S3
  was not run and requires user confirmation.

### T164 official staged acceptance (2026-12-27, PASS)

Official staged acceptance ran in strict S0 `stage0-5k` → S1 `stage1-20k` →
S2 `stage2-50k` order on one merged HEAD and contract tag:

- **Code / contract:** CA `integration/s13` commit
  `c4d574ef35032c70848f4f704534f277854a0210` (T171+T172 merged; T169
  budgets/tune/durability preserved), contract `contract-v1.5.3` commit
  `64c110d713f2c2c538900bc425860a11a4d6ea69` (wire unchanged
  `contract-v1.5.0`). Harness `scripts/loadtest.sh` unmodified; wrapper
  `/home/wyz/trial/tmp/t164_official_run.sh` ran the profile defaults
  (S2 3 rounds) and wrote pre/post isolation snapshots and
  `meta/hashes.txt` with SHA-256 + WORM manifest/tree hashes.
- **Environment:** VM `192.168.5.133` `testVM`, 16 vCPU / 15,961 MiB / no swap
  / local ext4, quiet during run (user closed tty1 `htop`/console; no other
  workload), `SSHCA_LOADTEST_LOCAL_ROOT=/home/wyz/trial`, Postgres 4 CPU /
  3.25 GiB container cap, `max_wal_size=2GB`/`min_wal_size=256MB`,
  `fsync=on`/`full_page_writes=on`/`synchronous_commit=on`.
- **Evidence:** host compact copies (WORM payloads remain on VM):
  `/data/sshca-loadtest/evidence/t164-official-stage0-5k-20261227T080211Z/`,
  `/data/sshca-loadtest/evidence/t164-official-stage1-20k-20261227T080211Z/`,
  `/data/sshca-loadtest/evidence/t164-official-stage2-50k-20261227T080211Z/`
  (each has `report.json`, `summary.txt`, `logs/`, `round-*/`, `meta/` and
  verified `SHA256SUMS`; remote VM full evidence paths are the corresponding
  `/home/wyz/trial/evidence/t164-official-*-20261227T080211Z/`).
  Stage report SHA-256: S0 `report.json`
  `82894a17a1b1d161a552da2d766af547d88159c30c7bf46c8e18e358e0554501`,
  `summary.txt` `ba00840070c499af01881a7a231fb48d51eee3df476a4d93879ef5d92799106a`,
  `postgres.log` `2a789405c2842baa9a5d7b1156c821290f20ab3bf0cd0fdcd494919cebadd76f`;
  S1 `report.json` `d3951ece347e8f001bbf9c0e96324128fd6f412ae5169c4d4176535da6557318`,
  `summary.txt` `eebbfdbbd07daf8e97c8cb576068ac6806b8069508572709fb2984552f7e59a8`,
  `postgres.log` `f5b8cc1b78f3401817001854ed0e1e55df2cacf7c60568c6fc0e2cabc6501715`;
  S2 `report.json` `757a480d439adfbf0ded07d2ff2d436be9b9cf14ad615677a52b9bf3e52a80b0`,
  `summary.txt` `68d5b6aa0f1fe642c690d7524430c20827e20db2c93ad04f75fbf239d2678b03`,
  `postgres.log` `3efcb9fd79b11f6404806d0294d1c68afd3455f3193bfcfa5bb6ba158c270138`.
- **Results (all `passed=true`, findings none, exit 0):**
  - S0 `stage0-5k` (1 round): 30,000/30,000 legal, 0 failed/5xx, success 1.0,
    250.0 req/s, 1250 audit events/s; interactive p95/p99 10.184/16.398 ms;
    audit p95/p99 36.215/58.346 ms max 64.477 ms; 150,000 measurement events
    accepted/exported (187,500 sent incl. warmup), `export_verified=true`,
    missing/duplicates/errors 0, chain head 206,250; ETag 8,280/8,280 304 +
    4,920/4,920 200; PG RSS 1,393,188,864 B, PG CPU 1.23/4 cores; storage PG
    945,855,701 B, total 946,823,320 B; cleanup PASS (418,937,879→11,222,039
    B).
  - S1 `stage1-20k` (1 round): 59,999/59,999 legal, success 1.0, 499.992 req/s,
    2500 audit events/s; interactive p95/p99 11.670/22.366 ms; audit p95/p99
    44.542/66.011 ms (max 252.240 ms); 300,000 measurement events
    accepted/exported (375,000 incl. warmup), `export_verified=true`,
    missing/duplicates/errors 0, chain head 412,500; ETag 16,560/16,560 304 +
    9,840/9,840 200; PG RSS 2,895,372,288 B, PG CPU 3.98/4 cores; storage PG
    1,863,449,813 B, total 1,865,381,185 B; cleanup PASS
    (833,215,511→17,202,199 B).
  - S2 `stage2-50k` (3 rounds, all PASS): R1/R2/R3 requests
    299,998/299,998/299,997 legal, 0 failed/5xx, success 1.0, throughput
    999.993/999.993/999.990 req/s, audit 5000 events/s; interactive p95/p99
    14.549/24.212, 15.954/26.381, 13.257/21.483 ms; audit p95/p99
    53.675/72.682, 55.987/88.990, 48.977/77.460 ms (max 126.025/166.750/331.480
    ms); every round 1,800,000 audit events accepted/exported (1,500,000
    measurement) with `export_verified=true`, missing/duplicates/errors 0,
    chain head 1,980,000; ETag every round 82,800/82,800 304 + 49,200/49,200
    200 with 0 violations; PG peak RSS
    3,489,640,448/3,489,660,928/3,489,660,928 B < 3,758,096,384 B; PG CPU
    2.91/3.27/2.95 of 4.0 cores; CA CPU 1.70/1.82/1.88 of 4.0; mocks/harness
    within budgets; no OOM/restart; storage PG data+WAL
    6,092,430,549/6,092,086,485/6,095,846,613 B < 6,442,450,944 B, temp
    9,255,890/18,507,917/27,759,938 B < 1 GiB, total
    6,101,686,439/6,110,594,402/6,123,606,551 B < 7,516,192,768 B, end free
    40,358,068,224/35,900,665,856/31,443,152,896 B (37.6/33.4/29.3 GiB) ≥
    2 GiB; cleanup/vacuum/checkpoint/local-stage removal
    PASS each round (DB bytes after 29,752,343/29,826,071/29,891,607).
- **Earlier same-day official FAIL retained:** the first 2026-12-27 official
  run on pre-fix `2d3e70b` passed S0/S1 but failed S2 (R2 stale
  `FindExistingAuditEvents` generic Seq Scan timeout losing 500 events; R3
  separate `FindExistingAuditEvents` cancel plus ~7–8 s global stall from
  user-opened tty1 `htop`/console interference) and is recorded in the T164
  issue and T169/T171/T172 evidence; T171/T172 fixed the stale-plan root cause
  and the passing rerun above had no such interference.
- **Limits / next:** S3 100k has not been run; it requires explicit user
  confirmation after this smooth S2 pass. S4 200k remains non-blocking.
  Manual gates (real target-host sshd, real CA+mTLS Linux/Windows BreakGlass
  offline activation) remain **not executed**; macOS CI remains deferred and
  is not claimed green; Android S14 not started; Emergency CA is optional
  product v1.1 scope (not a contract version/no endpoints). T156 final closeout
  verification/handoff and CI/PR-merge disposition are recorded in local
  `.scratch/s13-handoff.md` and
  https://github.com/wuyuzaddd/ssh-ca-center/issues/175 (not committed; do not
  claim a future T156 branch CI run).

## Performance-sensitive rerun rule

Per contract `docs/agents/review-checklist.md` and the baseline §5, changes to
issuance/signer, Postgres persistence/transactions/queries, audit chain/batch
ingestion/export, CA public-key bundle/KRL/ETag, auth/token/mTLS paths, or this
load harness itself must rerun or cite the baseline before merge/release:

- at minimum the applicable stage/CI profile for affected changes/PRs that
  touch those paths (use the contract-v1.5.3 staged `stage0-5k`/`stage1-20k`/
  `stage2-50k` profiles as applicable, or the §2.2 `ci` 50k profile for light
  verification), with the report/evidence cited in the PR/issue;
- the current target staged profile (S2 50k, 3 rounds; T164 official
  S0→S1→S2 acceptance PASSED on 2026-12-27 on merged `c4d574e` /
  `contract-v1.5.3`) before an S13/release capacity claim and for any change to
  the fixed data/load/environment/threshold specification (which additionally
  requires a reviewed contract docs-only change first); the S4 200k legacy
  full profile is a non-blocking stretch.

Changes that alter the dataset size, workload mix, reference environment,
measurement method or thresholds must not be landed by editing the harness
alone. Record any failure or deviation in the PR/issue with the report path.
