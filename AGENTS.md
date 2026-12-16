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
