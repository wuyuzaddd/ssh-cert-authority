# Agent notes

Governance is the project-wide file:
https://github.com/wuyuzaddd/ssh-ca-center/blob/main/AGENTS.md

Repository-specific rules:

- Branch from `main`; use `fix/tNN-slug`; open a PR; never commit project work to `master` (upstream mirror) or push `main`.
- Local verification: run `scripts/agent-test.sh` (CPU-bounded with `taskset`/`GOMAXPROCS` locally; unlimited under `GITHUB_ACTIONS=true`/`CI`). `scripts/check_contract_pin.py [--contract-dir PATH]` verifies the contract checkout tag matches CI.
- Postgres integration tests require `SSHCA_TEST_DATABASE_URL`; CI runs them with 0 skips (a local temporary Postgres container is fine; remove it afterward).
- Ticket/review/handoff templates live in the contract repo `docs/agents/`; use them for all tickets/fix loops.
- Never commit secrets, private keys, local DB dumps, `.env`, or generated binaries.
- Contract baseline: `contract-v1.5.1` (docs-only tag; wire contract remains `contract-v1.5.0`; `models/go` via local `replace`).
- Performance baseline: fixed profiles, thresholds, reference environment and storage budgets live in the contract repository `docs/performance-baseline.md` (docs-only `contract-v1.5.1`); do not relax them in the harness. The repeatable harness/runbook is `cmd/ca-loadtest` + `internal/loadtest` + `scripts/loadtest.sh` + `docs/performance-testing.md`: PR CI runs only the lightweight `smoke` profile; CI scale runs `ci` (200k devices, medium load, integrity assertions); release uses `full` (3 rounds) with local non-CI work/evidence defaults on the tuned local `/data` volume (`SSHCA_LOADTEST_LOCAL_ROOT`) and CI evidence uploaded as an artifact (no NAS fallback; explicit off-volume paths are recorded in `report.notes`). Performance-sensitive changes (issuance/signer, Postgres persistence/transactions/queries, audit chain/ingestion/export, CA public-key bundle/KRL/ETag, auth/token/mTLS paths, or the load harness itself) must rerun or cite the baseline (at least CI scale; full before release) per the contract review checklist; Postgres data/WAL must stay on local disk, never NAS; never commit secrets/private keys/DB dumps/evidence reports.
