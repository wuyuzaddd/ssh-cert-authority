# CA load harness and performance acceptance runbook (S13 / T154)

This runbook covers the repeatable CA load harness delivered by
`wuyuzaddd/ssh-ca-center#173` (T154 / S13-9). The normative thresholds,
reference environment, fixed workload profile, measurement method and storage
budgets are owned by the contract repository's
[`docs/performance-baseline.md`](https://github.com/wuyuzaddd/ssh-ca-center/blob/main/docs/performance-baseline.md)
at `contract-v1.5.1`; this document explains how to run and operate the CA
implementation against that baseline. The harness never relaxes or substitutes
those values, and it does not change the frozen wire contract.

## Components

- `cmd/ca-loadtest` + `internal/loadtest` — external HTTP/mTLS harness:
  deterministic 200k-device dataset seeding (bulk Postgres COPY, streaming, no
  dump files), pre-seeded pending-approval and status-poll pools, open-loop
  mixed workload at the fixed profile rate, device-signed audit batch uploads
  (batch size from the profile, ≤500), controlled mid-measurement bundle ETag
  change with 200→304 verification, process/cgroup/storage sampling,
  streamed WORM export verification (sidecars/manifest/chain/batch signatures/
  exact sent-event membership), transient-state cleanup/vacuum, and
  machine-readable `report.json` output.
- `scripts/loadtest.sh` — runbook entrypoint. It validates the contract pin,
  builds the CA binaries, starts an ephemeral local-disk Postgres container and
  the T148-compatible dev services (`ca-dev-init` runtime secrets/certs,
  `ca-mock-openbao`, `ca-mock-idp`, `deploy/compose/policy.yaml`), migrates and
  imports the mock CA public key with `ca-admin`, starts the real `ca-service`
  process over TLS, runs the harness, archives logs/report/WORM evidence, and
  cleans up containers/processes/local state on success, failure and interrupt.
  It reuses the T147 bootstrap/CLI path and T148 service behavior but runs the
  CA/mocks as local binaries with the fixed CPU/memory budgets so the 200k
  device dataset and 1,000 req/s profile fit the 12-core/8 GiB workstation.
- `.github/workflows/load-smoke.yml` — PR CI lightweight smoke (`smoke` profile).
- `.github/workflows/load-baseline.yml` — CI 200k-device scale profile (`ci`
  profile), run on pushes to `main`/`integration/s13`, nightly schedule and
  manual dispatch; it never replaces the release full-profile gate.

The load traffic uses only external HTTPS + mTLS endpoints against a real CA
process and real Postgres. No internal function micro-benchmark is used as
performance evidence.

## Fixed profiles and assertions

The process reads the fixed profiles from `internal/loadtest/profile.go`, which
mirrors `docs/performance-baseline.md`:

| Profile | Devices / subjects / targets | HTTP rate | Warmup / measure | Rounds | Audit | Use |
|---|---|---:|---|---:|---|---|
| `smoke` | 1,000 / 100 / 100 | 50 req/s | 5 s / 15 s | 1 | 50 events/batch, 100 events/s | PR CI smoke |
| `ci` | 200,000 / 20,000 / 10,000 | 250 req/s | 30 s / 120 s | 1 | 250 events/batch, 1,250 events/s | CI scale profile |
| `full` | 200,000 / 20,000 / 10,000 | 1,000 req/s | 60 s / 300 s | 3 | 500 events/batch, 5,000 events/s | Release full profile |

Audit request rates are computed from the profile's audit event target and
batch size (for example `full` = 10 audit POST/s; `ci` = 5 POST/s; `smoke` = 2
POST/s). The remaining non-audit requests are split across the six non-audit
endpoints by renormalizing the §2.1 weights (30/30/15/10/10/4, sum 99) so the
total endpoint request rate equals the profile HTTP rate.

Throughput is completed legal requests (audit batches included) divided by the
fixed measurement window duration (warmup excluded); audit event throughput is
summed `accepted` receipt events divided by that same window. The separate
`wall_seconds` field records how long measured requests took to drain after the
window, without shrinking the throughput denominator; slow completions are
caught by the latency percentiles and timeout failures.

Assertions implement §4 of the baseline: zero unexpected 5xx, legal success
rate ≥99.9%, interactive p95/p99 ≤250/500 ms and audit-batch p95/p99
≤500/1,000 ms (full/ci; smoke skips the latency gates and the controlled-ETag-
change gate as specified in §2.3 but still exercises the change and reports
it), throughput ≥99% of the configured request/audit target, audit zero
loss/duplicate/rejected with export/chain/batch-signature verification,
100% ETag/304 correctness, component CPU/RSS and storage budgets, and cleanup. Any failure
leaves a non-zero exit status, a report with `findings` and bounded
`failure_samples`, and logs in the evidence directory.

### Interpretation notes / known contract-to-implementation detail

- `GET /v1/approvals/pending` is listed with `If-None-Match` in the baseline
  table, but the frozen `contract-v1.5.0` OpenAPI surface (and current CA
  handler) has no ETag/304 semantics for that endpoint. The harness sends a
  conditional header, accepts the documented legal 200 response, verifies the
  JSON body, and counts 304 correctness strictly for the endpoints that define
  conditional requests (`GET /v1/ca/public-keys`, `GET /v1/revocations/krl`,
  `GET /v1/certificates/{request_id}`). It reports
  `etag.pending_conditional_sent`/`etag.pending_conditional_304` separately so
  this deviation is visible rather than silently passed off as a 304.
- Device mTLS certificates and audit migrations use the real CA mTLS/JWT/API
  code paths. The 200k dataset is bulk-loaded with deterministic device keys,
  X.509 certificates and Postgres `COPY`; all active load devices are real
  registered devices that authenticate over TLS and upload device-signed audit
  batches. No private keys or database dumps are written to the repository or
  evidence directory.
- The CA service and mocks run with the reference component budgets:
  Postgres `--memory=3g --cpus=4` with local bind-mounted PGDATA/WAL,
  `GOMAXPROCS=4`/`GOMEMLIMIT=1280MiB` for CA, `GOMAXPROCS=2` for the harness,
  and `taskset` pinning locally when 12 CPUs are available (CI leaves CPU
  unrestricted as required by repository CI rules, while Postgres still uses
  its 4-CPU cgroup quota). Postgres data/WAL are measured from the local work
  directory; NAS paths are never passed to the storage sampler or Postgres.

## Commands

Prerequisites: Go 1.24, Docker Engine + Compose v2, `curl`, Python 3, and a
contract checkout at `contract-v1.5.1` (set `SSHCA_CONTRACT_DIR` if it is not
the sibling `../sshCA-center`, which must be linked to the pinned checkout for
the Go `replace` used by all CA builds).

```bash
# PR CI lightweight smoke (small data, short window; §2.3 assertions: no
# unexpected 5xx, legal statuses/throughput, 304, audit export/chain, cleanup;
# no p95/p99 or ETag-change gate). Safe to run often; cleans up state.
SSHCA_CONTRACT_DIR=/path/to/ssh-ca-center-contract-v1.5.1 \
  scripts/loadtest.sh --profile smoke --evidence-dir ./loadtest-evidence/smoke

# CI 200k-device scale profile (medium load + integrity assertions + budget).
SSHCA_CONTRACT_DIR=/path/to/ssh-ca-center-contract-v1.5.1 \
  scripts/loadtest.sh --profile ci --evidence-dir ./loadtest-evidence/ci

# Local/release full profile runbook (12 cores / 8 GiB, 3 measured rounds of
# 300 s after 60 s warmup at 1,000 req/s and 5,000 audit events/s).
SSHCA_CONTRACT_DIR=/path/to/ssh-ca-center-contract-v1.5.1 \
  scripts/loadtest.sh --profile full \
    --evidence-dir /mnt/sshca-nas/tmp/sshca-s13/T154-full-$(date -u +%Y%m%dT%H%M%SZ)

# Local short sanity check of the full-property rate for debugging only (one
# round; NOT a 3-round release full-profile claim; the report records the
# override in notes):
scripts/loadtest.sh --profile full --rounds 1 --evidence-dir /tmp/t154-full-short
```

The script prints the evidence path and exits non-zero on any assertion or
infrastructure failure. `report.json` (and `round-N/report.json`) is the
machine-readable evidence; `summary.txt` is a human summary; `logs/` holds CA,
mock, migration and Postgres logs; `round-N/worm/` holds the streamed WORM
JSONL export verified by the harness. `ca-loadtest finalize` merges the
runner's container/workdir cleanup status into `report.json` after the script
stops services and removes local state.

Sample post-run checks:

```bash
jq '.passed, .findings, .rounds[] | {round, passed, metrics: {requests: .metrics.total_requests, success_rate: .metrics.success_rate, p95: .metrics.interactive_latency_ms.p95_ms, audit: .metrics.audit_integrity, resources: .metrics.resources.passed, cleanup: .metrics.cleanup.passed}}' \
  /mnt/sshca-nas/tmp/sshca-s13/T154-full-*/report.json
```

### Local full-profile runbook (12 cores / 8 GiB, no swap)

1. Confirm no other heavy processes are running (`uptime`/`free -m`); the
   reference measurement assumes an otherwise idle 12C/8G host. Confirm the
   local root disk has at least ~8 GiB free (Postgres data+WAL stay on local
   disk under `/var/tmp`; the script enforces `≤4 GiB Postgres+WAL`,
   `≤1 GiB` temporary files, total `≤5 GiB` and `≥2 GiB` free in the report).
2. Put the contract checkout at `contract-v1.5.1` outside the CA repo and set
   `SSHCA_CONTRACT_DIR`.
3. Ensure the SMB NAS is mounted at `/mnt/sshca-nas` with writable
   `/mnt/sshca-nas/tmp/sshca-s13`. The script writes reports/logs/WORM only to
   that evidence directory, never Postgres data/WAL. NAS credentials remain in
   an operator-owned 0600 file outside the repo (the runbook does not read or
   log them). If the NAS mount is unavailable, the script falls back to
   `loadtest-evidence/` locally and records the degradation in
   `runner_cleanup.evidence_degraded`; the core smoke is never blocked by SMB.
4. Run the full command above (3 rounds are required for a release full-profile
   claim). For a shorter local sanity run use `--rounds 1` and label the report
   as non-release evidence.
5. Verify `report.json` has `passed: true`, all three rounds pass independently,
   `runner_cleanup` shows container/workdir removed and zero leftover
   processes, and archive the NAS evidence path in the ticket/handoff record.

On failure the script prints component log tails, stops services, removes the
container and workdir (unless `SSHCA_LOADTEST_KEEP=1` is set explicitly for
debugging), merges cleanup into the report, and exits non-zero. Do not edit
thresholds or durations to make a run pass; any environment/hardware deviation
must be recorded in the report/issue and a contract docs-only revision is
required before changing the baseline.

## Performance-sensitive rerun rule

Per contract `docs/agents/review-checklist.md` and the baseline §5, changes to
issuance/signer, Postgres persistence/transactions/queries, audit chain/batch
ingestion/export, CA public-key bundle/KRL/ETag, auth/token/mTLS paths, or this
load harness itself must rerun or cite the baseline before merge/release:

- at minimum the CI-scale profile (`ci`) for affected changes/PRs that touch
  those paths, with the report/evidence cited in the PR/issue;
- the release full profile (`full`, 3 rounds) before an S13/release claim and
  for any change to the fixed data/load/environment/threshold specification
  (which additionally requires a reviewed contract docs-only change first).

Changes that alter the dataset size, workload mix, reference environment,
measurement method or thresholds must not be landed by editing the harness
alone. Record any failure or deviation in the PR/issue with the report path.
