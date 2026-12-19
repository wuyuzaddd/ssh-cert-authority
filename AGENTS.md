# Agent notes

Governance is the project-wide file:
https://github.com/wuyuzaddd/ssh-ca-center/blob/main/AGENTS.md

Repository-specific rules:

- Branch from `main`; use `fix/tNN-slug`; open a PR; never commit project work to `master` (upstream mirror) or push `main`.
- Local verification: run `scripts/agent-test.sh` (CPU-bounded with `taskset`/`GOMAXPROCS` locally; unlimited under `GITHUB_ACTIONS=true`/`CI`). `scripts/check_contract_pin.py [--contract-dir PATH]` verifies the contract checkout tag matches CI.
- Postgres integration tests require `SSHCA_TEST_DATABASE_URL`; CI runs them with 0 skips (a local temporary Postgres container is fine; remove it afterward).
- Ticket/review/handoff templates live in the contract repo `docs/agents/`; use them for all tickets/fix loops.
- Never commit secrets, private keys, local DB dumps, `.env`, or generated binaries.
- Contract baseline: `contract-v1.5.2` (docs-only tag; wire contract remains `contract-v1.5.0`; `models/go` via local `replace`).
- Performance baseline: contract `docs/performance-baseline.md` at docs-only `contract-v1.5.2` defines staged profiles S0–S4 (current target S2 = 50,000 devices; CI profile 50k/batch 500) and local ZFS `/data` evidence with no NAS; do not relax thresholds. The harness/runbook (`cmd/ca-loadtest` + `internal/loadtest` + `scripts/loadtest.sh` + `docs/performance-testing.md`) still carries the pre-T158 profile set (`ci`/`full` at 200k devices, `ci` batch 250) until T160 (`wuyuzaddd/ssh-ca-center#180`) aligns it with the staged profiles; report `BaselineContract: contract-v1.5.2` is a version pin, not a claim that staged profiles are implemented. PR CI runs lightweight `smoke`; the CI scale workflow currently runs the pre-T160 `ci` profile; legacy `full` 200k is a non-blocking stretch under T158/T164. Local non-CI work/evidence defaults to the tuned local `/data` volume (`SSHCA_LOADTEST_LOCAL_ROOT`); no NAS fallback; explicit off-volume paths are recorded in `report.notes`; CI evidence is uploaded as an artifact. Performance-sensitive changes (issuance/signer, Postgres persistence/transactions/queries, audit chain/ingestion/export, CA public-key bundle/KRL/ETag, auth/token/mTLS paths, or the load harness itself) must rerun or cite the baseline and record evidence/storage deviations per the stage-report rules; Postgres data/WAL must stay on local disk, never NAS; never commit secrets/private keys/DB dumps/evidence reports.
