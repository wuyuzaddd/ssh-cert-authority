#!/usr/bin/env bash
# Repeatable S13/T154 CA load harness runner.
#
# Usage:
#   scripts/loadtest.sh [--profile smoke|stage0-5k|stage1-20k|stage2-50k|stage3-100k|ci|full] [--rounds N] \
#     [--evidence-dir DIR] [--workdir DIR] [--keep] [--quiet]
#
# Starts a dedicated local Postgres container (data/WAL on the local disk work
# directory), the T148 dev-init/mock services and the real CA binary, then runs
# `ca-loadtest run`. Local (non-CI) runs default work and evidence storage to
# the tuned local volume root (SSHCA_LOADTEST_LOCAL_ROOT, default
# /data/sshca-loadtest): work under .../work/<profile>.XXXXXX and evidence
# (report.json, summary.txt, WORM exports, logs) under
# .../evidence/<profile>-<stamp>. Local defaults fail closed if /data is not
# available and never fall back to /var/tmp or a NAS mount. CI runs use the
# runner temp directory/workspace and upload evidence as an artifact. Explicit
# --workdir/--evidence-dir paths are respected and recorded in report notes if
# off the tuned volume. All services/containers/local state are cleaned up on
# success, failure and interrupt; secrets are generated into temporary 0600
# files outside the repo.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILE="smoke"
ROUNDS=""
EVIDENCE_ARG=""
WORKDIR_ARG=""
KEEP="${SSHCA_LOADTEST_KEEP:-0}"
QUIET=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --profile) PROFILE="${2:?--profile needs a value}"; shift 2 ;;
    --profile=*) PROFILE="${1#*=}"; shift ;;
    --rounds) ROUNDS="${2:?--rounds needs a value}"; shift 2 ;;
    --rounds=*) ROUNDS="${1#*=}"; shift ;;
    --evidence-dir) EVIDENCE_ARG="${2:?--evidence-dir needs a value}"; shift 2 ;;
    --evidence-dir=*) EVIDENCE_ARG="${1#*=}"; shift ;;
    --workdir) WORKDIR_ARG="${2:?--workdir needs a value}"; shift 2 ;;
    --workdir=*) WORKDIR_ARG="${1#*=}"; shift ;;
    --keep) KEEP=1; shift ;;
    --quiet) QUIET=1; shift ;;
    -h|--help) sed -n '1,20p' "$0"; exit 0 ;;
    *) echo "loadtest: unknown argument $1" >&2; exit 2 ;;
  esac
done
case "$PROFILE" in
  smoke|stage0-5k|stage1-20k|stage2-50k|stage3-100k|ci|full) ;;
  *) echo "loadtest: unknown profile '$PROFILE' (want smoke, stage0-5k, stage1-20k, stage2-50k, stage3-100k, ci or full)" >&2; exit 2 ;;
esac

log() { if [ "$QUIET" = "0" ]; then echo "loadtest: $*" >&2; fi; }
fail() { echo "loadtest: $*" >&2; exit 1; }

CONTRACT_DIR="${SSHCA_CONTRACT_DIR:-$ROOT/../sshCA-center}"
if [ ! -f "$CONTRACT_DIR/models/go/go.mod" ]; then
  echo "loadtest: contract checkout not found at $CONTRACT_DIR (set SSHCA_CONTRACT_DIR)" >&2
  exit 1
fi
CONTRACT_DIR="$(cd "$CONTRACT_DIR" && pwd)"
PIN_OUT="$(python3 "$ROOT/scripts/check_contract_pin.py" --contract-dir "$CONTRACT_DIR")" || {
  echo "loadtest: contract pin check failed" >&2
  exit 1
}
echo "$PIN_OUT"
CONTRACT_TAG="$(printf '%s\n' "$PIN_OUT" | sed -n 's/^Contract checkout tag: //p' | head -n1)"
[ -n "$CONTRACT_TAG" ] || CONTRACT_TAG="contract-v1.5.2"

for bin in docker curl python3 go; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    echo "loadtest: required host tool '$bin' is not installed" >&2
    exit 1
  fi
done

ports=($(python3 - <<'PY'
import socket
sockets = []
ports = []
try:
    while len(ports) < 4:
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        p = s.getsockname()[1]
        if p in ports:
            s.close(); continue
        ports.append(p); sockets.append(s)
    print(" ".join(str(p) for p in ports))
finally:
    for s in sockets:
        s.close()
PY
))
[ "${#ports[@]}" -eq 4 ] || { echo "loadtest: unable to allocate loopback ports" >&2; exit 1; }
CA_PORT="${SSHCA_LOADTEST_CA_PORT:-${ports[0]}}"
PG_PORT="${SSHCA_LOADTEST_PG_PORT:-${ports[1]}}"
OPENBAO_PORT="${SSHCA_LOADTEST_OPENBAO_PORT:-${ports[2]}}"
IDP_PORT="${SSHCA_LOADTEST_IDP_PORT:-${ports[3]}}"

is_ci=0
if [ "${GITHUB_ACTIONS:-}" = "true" ] || [ -n "${CI:-}" ]; then is_ci=1; fi

TUNED_VOLUME="/data"
LOCAL_ROOT_OVERRIDE=0
if [ -n "${SSHCA_LOADTEST_LOCAL_ROOT:-}" ]; then
  LOCAL_ROOT="$SSHCA_LOADTEST_LOCAL_ROOT"
  LOCAL_ROOT_OVERRIDE=1
else
  LOCAL_ROOT="${TUNED_VOLUME}/sshca-loadtest"
fi
NOTES=()

# Resolve the local (non-CI) tuned-volume root. The default fails closed when
# /data is absent/not writable so test data never silently lands on /var/tmp or
# the root filesystem.
prepare_local_root() {
  if [ "$LOCAL_ROOT_OVERRIDE" = "0" ]; then
    if [ ! -d "$TUNED_VOLUME" ] || [ ! -w "$TUNED_VOLUME" ]; then
      fail "local tuned volume $TUNED_VOLUME is unavailable or not writable; set SSHCA_LOADTEST_LOCAL_ROOT or pass --workdir/--evidence-dir explicitly"
    fi
  fi
  mkdir -p "$LOCAL_ROOT" || fail "unable to create local root $LOCAL_ROOT"
  LOCAL_ROOT="$(cd "$LOCAL_ROOT" && pwd -P)"
}

path_on_tuned_volume() {
  local path="$1"
  [ -d "$TUNED_VOLUME" ] || return 1
  while [ ! -e "$path" ] && [ "$path" != "/" ] && [ "$path" != "." ]; do
    path="$(dirname "$path")"
  done
  [ -e "$path" ] || return 1
  local tuned_dev path_dev
  tuned_dev="$(stat -c %d "$TUNED_VOLUME" 2>/dev/null)" || return 1
  path_dev="$(stat -c %d "$path" 2>/dev/null)" || return 1
  [ -n "$tuned_dev" ] && [ "$tuned_dev" = "$path_dev" ]
}

record_off_volume() {
  local kind="$1" path="$2" note
  note="$kind $path is not on the tuned local volume $TUNED_VOLUME"
  NOTES+=("$note")
  log "WARNING: $note"
}

WORK_EXPLICIT=0
if [ -n "$WORKDIR_ARG" ]; then
  WORK="$WORKDIR_ARG"
  WORK_EXPLICIT=1
  mkdir -p "$WORK" || fail "unable to create work directory $WORK"
elif [ "$is_ci" = "1" ]; then
  CI_TMP="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
  WORK="$(mktemp -d "$CI_TMP/sshca-loadtest.${PROFILE}.XXXXXX")" || fail "unable to create CI work directory under $CI_TMP"
else
  prepare_local_root
  mkdir -p "$LOCAL_ROOT/work" || fail "unable to create local work root $LOCAL_ROOT/work"
  WORK="$(mktemp -d "$LOCAL_ROOT/work/${PROFILE}.XXXXXX")" || fail "unable to create local work directory under $LOCAL_ROOT/work"
fi
WORK="$(cd "$WORK" && pwd -P)"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
EVID_EXPLICIT=0
if [ -n "$EVIDENCE_ARG" ]; then
  EVID="$EVIDENCE_ARG"
  EVID_EXPLICIT=1
elif [ "$is_ci" = "1" ]; then
  EVID="$ROOT/loadtest-evidence/${PROFILE}-${STAMP}"
else
  prepare_local_root
  mkdir -p "$LOCAL_ROOT/evidence" || fail "unable to create local evidence root $LOCAL_ROOT/evidence"
  EVID="$LOCAL_ROOT/evidence/${PROFILE}-${STAMP}"
fi
mkdir -p "$EVID/logs" || fail "unable to create evidence directory $EVID/logs"
EVID="$(cd "$EVID" && pwd -P)"
if [ "$is_ci" = "0" ]; then
  if [ "$WORK_EXPLICIT" = "0" ] && [ "$LOCAL_ROOT_OVERRIDE" = "0" ] && ! path_on_tuned_volume "$WORK"; then
    fail "default local work directory $WORK is not on tuned volume $TUNED_VOLUME"
  fi
  if [ "$EVID_EXPLICIT" = "0" ] && [ "$LOCAL_ROOT_OVERRIDE" = "0" ] && ! path_on_tuned_volume "$EVID"; then
    fail "default local evidence directory $EVID is not on tuned volume $TUNED_VOLUME"
  fi
  if { [ "$WORK_EXPLICIT" = "1" ] || [ "$LOCAL_ROOT_OVERRIDE" = "1" ]; } && ! path_on_tuned_volume "$WORK"; then
    record_off_volume "workdir" "$WORK"
  fi
  if { [ "$EVID_EXPLICIT" = "1" ] || [ "$LOCAL_ROOT_OVERRIDE" = "1" ]; } && ! path_on_tuned_volume "$EVID"; then
    record_off_volume "evidence directory" "$EVID"
  fi
fi

BIN_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sshca-loadtest-bin.XXXXXX")"
chmod 700 "$BIN_DIR"

PG_NAME="sshca-loadtest-pg-$$"
PG_TUNE=(
  -c max_connections=200
  -c wal_compression=zstd
  -c checkpoint_completion_target=0.9
  -c checkpoint_timeout=30min
  -c effective_io_concurrency=32
  -c random_page_cost=1.1
  -c commit_delay=1000 -c commit_siblings=5
  -c work_mem=8MB -c maintenance_work_mem=512MB
  # T163 durability settings are explicit and never relaxed: every commit and
  # checkpoint stays fsync/synchronous_commit/full_page_writes durable. WAL
  # sizing was tightened after compact payload/export-range measurements so
  # data+WAL peak stays within the 4 GiB local / 2 GiB CI storage budgets.
  -c fsync=on -c full_page_writes=on -c synchronous_commit=on
  # The harness runs explicit VACUUM (ANALYZE) during per-round cleanup and
  # measures the fixed CA workload; prevent background autovacuum/autoanalyze
  # bursts from silently competing with the measurement window.
  -c autovacuum=off
)
# Keep the reference container limits (4 CPU / 3 GiB RSS) while using the
# tuned checkpoint/WAL settings that avoid the baseline host's ~25 s forced
# checkpoints. Shared buffers and WAL sizing stay within each profile's
# contract storage budget (smoke <=0.5GiB, CI 50k <=2GiB, staged S0-S4/full
# local <=4GiB); max_wal_size is bounded by the budget rather than the
# production 8GiB value.
case "$PROFILE" in
  smoke)
    PG_TUNE+=(-c shared_buffers=512MB -c effective_cache_size=2GB -c wal_buffers=16MB \
      -c max_wal_size=256MB -c min_wal_size=64MB)
    ;;
  ci)
    PG_TUNE+=(-c shared_buffers=2GB -c effective_cache_size=4GB -c wal_buffers=16MB \
      -c max_wal_size=768MB -c min_wal_size=192MB)
    ;;
  stage0-5k|stage1-20k|stage2-50k|stage3-100k|full)
    PG_TUNE+=(-c shared_buffers=2GB -c effective_cache_size=6GB -c wal_buffers=16MB \
      -c max_wal_size=1GB -c min_wal_size=256MB)
    ;;
esac
PG_STARTED=0
PG_REMOVED=1
CA_PID=""
OPENBAO_PID=""
IDP_PID=""
HARNESS_STATUS=1
CLEANUP_ERRORS=()

copy_logs() {
  if [ -d "$WORK/logs" ]; then
    mkdir -p "$EVID/logs"
    cp -a "$WORK/logs/." "$EVID/logs/" 2>/dev/null || true
  fi
}

# Remove a work directory that may contain files created by the root Postgres
# daemon inside the postgres-data bind mount (non-root CI runners cannot remove
# uid-999-owned files directly). Only invoked when the normal host rm fails.
remove_workdir() {
  if rm -rf "$WORK" 2>/dev/null; then
    return 0
  fi
  log "host workdir removal failed; cleaning container-owned postgres-data via one-shot root container"
  local helper_name="sshca-loadtest-cleanup-$$"
  local helper_output=""
  if ! helper_output="$(docker run --rm --name "$helper_name" --user 0:0 --entrypoint sh \
      --mount "type=bind,source=$WORK,target=/work" postgres:16-alpine \
      -c 'rm -rf /work/postgres-data' 2>&1)"; then
    CLEANUP_ERRORS+=("failed to clean container-owned postgres-data in $WORK: ${helper_output:-docker run failed}")
  fi
  if docker inspect "$helper_name" >/dev/null 2>&1; then
    docker rm -f "$helper_name" >/dev/null 2>&1 || true
    if docker inspect "$helper_name" >/dev/null 2>&1; then
      CLEANUP_ERRORS+=("cleanup helper container $helper_name still exists")
    fi
  fi
  rm -rf "$WORK" 2>/dev/null
}

cleanup() {
  local status=$?
  trap - EXIT INT TERM
  set +e
  for pid in "$CA_PID" "$OPENBAO_PID" "$IDP_PID"; do
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
    fi
  done
  # Wait briefly for graceful shutdown, then force-kill leftovers.
  local deadline=$((SECONDS + 5))
  while [ "$SECONDS" -lt "$deadline" ]; do
    local alive=0
    for pid in "$CA_PID" "$OPENBAO_PID" "$IDP_PID"; do
      if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then alive=1; fi
    done
    [ "$alive" = "0" ] && break
    sleep 0.2
  done
  for pid in "$CA_PID" "$OPENBAO_PID" "$IDP_PID"; do
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      kill -9 "$pid" 2>/dev/null || true
    fi
  done
  wait 2>/dev/null || true

  if [ "$PG_STARTED" = "1" ]; then
    mkdir -p "$WORK/logs"
    docker logs "$PG_NAME" >"$WORK/logs/postgres.log" 2>&1 || true
    if ! docker rm -f "$PG_NAME" >/dev/null 2>&1; then
      CLEANUP_ERRORS+=("failed to remove Postgres container $PG_NAME")
      PG_REMOVED=0
    fi
    if docker inspect "$PG_NAME" >/dev/null 2>&1; then
      CLEANUP_ERRORS+=("Postgres container $PG_NAME still exists")
      PG_REMOVED=0
    fi
    PG_STARTED=0
  fi
  copy_logs
  if [ "$status" -ne 0 ]; then
    echo "loadtest: FAILED (status $status); log tails:" >&2
    for logfile in "$EVID/logs/ca.log" "$EVID/logs/mock-openbao.log" "$EVID/logs/mock-idp.log" "$EVID/logs/postgres.log" "$EVID/logs/migrate.log" "$EVID/logs/bootstrap.log"; do
      if [ -s "$logfile" ]; then
        echo "--- $(basename "$logfile") ---" >&2
        tail -n 40 "$logfile" >&2 || true
      fi
    done
  fi
  local leftover=0
  for pid in "$CA_PID" "$OPENBAO_PID" "$IDP_PID"; do
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then leftover=$((leftover + 1)); kill -9 "$pid" 2>/dev/null || true; fi
  done
  if [ "$leftover" -gt 0 ]; then CLEANUP_ERRORS+=("leftover processes: $leftover"); fi
  local work_removed=false
  local free_path
  free_path="$(dirname "$WORK")"
  if [ "$KEEP" = "1" ]; then
    log "SSHCA_LOADTEST_KEEP=1: keeping work directory $WORK"
  else
    if remove_workdir; then
      work_removed=true
    else
      CLEANUP_ERRORS+=("failed to remove work directory $WORK")
    fi
  fi
  local free_bytes=0
  free_bytes="$(df -B1 --output=avail "$free_path" 2>/dev/null | tail -n1 | tr -d ' ' || echo 0)"
  [ -n "$free_bytes" ] || free_bytes=0
  if [ -f "$EVID/report.json" ]; then
    local finalize_args=(--evidence-dir "$EVID" --postgres-container-removed="$([ "$PG_REMOVED" = "1" ] && echo true || echo false)" --workdir-removed="$work_removed" --leftover-processes="$leftover" --free-bytes="$free_bytes")
    for note in "${NOTES[@]:-}"; do
      [ -n "$note" ] && finalize_args+=(--note "$note")
    done
    for err in "${CLEANUP_ERRORS[@]:-}"; do
      [ -n "$err" ] && finalize_args+=(--error "$err")
    done
    "$BIN_DIR/ca-loadtest" finalize "${finalize_args[@]}" || echo "loadtest: failed to finalize report" >&2
  fi
  rm -rf "$BIN_DIR"
  if [ "${#CLEANUP_ERRORS[@]}" -gt 0 ] && [ "$status" -eq 0 ]; then
    status=1
  fi
  if [ "$status" -eq 0 ]; then
    echo "loadtest: PASSED profile=$PROFILE report=$EVID/report.json"
  else
    echo "loadtest: FAILED profile=$PROFILE report=$EVID/report.json logs=$EVID/logs" >&2
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

log "profile=$PROFILE work=$WORK evidence=$EVID"
if [ "$QUIET" = "0" ]; then
  log "building CA binaries"
fi
GO_BUILD_FLAGS=(-trimpath)
(cd "$ROOT" && GOMAXPROCS=4 go build "${GO_BUILD_FLAGS[@]}" -o "$BIN_DIR/" \
  ./cmd/ca-service ./cmd/ca-admin ./cmd/ca-migrate ./cmd/ca-dev-init \
  ./cmd/ca-mock-openbao ./cmd/ca-mock-idp ./cmd/ca-loadtest) >/dev/null || fail "go build failed"

mkdir -p "$WORK/runtime" "$WORK/postgres-secret" "$WORK/openbao-secret" "$WORK/idp-secret" \
  "$WORK/postgres-data" "$WORK/logs" "$WORK/mocks/openbao" "$WORK/mocks/idp" "$WORK/run"
chmod 700 "$WORK"
SSHCA_COMPOSE_RUNTIME_DIR="$WORK/runtime" \
SSHCA_COMPOSE_POSTGRES_DIR="$WORK/postgres-secret" \
SSHCA_COMPOSE_OPENBAO_DIR="$WORK/openbao-secret" \
SSHCA_COMPOSE_IDP_DIR="$WORK/idp-secret" \
  "$BIN_DIR/ca-dev-init" || fail "ca-dev-init failed"

PG_PASSWORD="$(cat "$WORK/postgres-secret/postgres-password")"
(umask 077; printf 'POSTGRES_USER=sshca\nPOSTGRES_DB=sshca\nPOSTGRES_PASSWORD=%s\n' "$PG_PASSWORD" > "$WORK/pg.env")
unset PG_PASSWORD
SSHCA_DATABASE_URL="postgres://sshca:$(cat "$WORK/postgres-secret/postgres-password")@127.0.0.1:${PG_PORT}/sshca?sslmode=disable"
export SSHCA_DATABASE_URL

CA_PREFIX=()
MOCK_PREFIX=()
HARNESS_PREFIX=()
PG_CPU_ARGS=(--cpus=4)
CPUS_OUT="$(python3 - <<'PY'
import os
try:
    cpus = sorted(os.sched_getaffinity(0))
except Exception:
    cpus = list(range(os.cpu_count() or 1))
print(" ".join(str(c) for c in cpus))
PY
)"
read -r -a ALL_CPUS <<< "$CPUS_OUT"
[ "${#ALL_CPUS[@]}" -ge 1 ] || { echo "loadtest: unable to determine allowed CPUs" >&2; exit 1; }
cpus_slice() {
  local start="$1" count="$2" out=()
  local i
  for ((i = start; i < start + count && i < ${#ALL_CPUS[@]}; i++)); do
    out+=("${ALL_CPUS[$i]}")
  done
  local IFS=,
  echo "${out[*]}"
}
if command -v taskset >/dev/null 2>&1; then
  if [ "$is_ci" = "0" ] && [ "${#ALL_CPUS[@]}" -ge 12 ]; then
    CA_PREFIX=(taskset -c "$(cpus_slice 0 4)")
    MOCK_PREFIX=(taskset -c "$(cpus_slice 4 1)")
    HARNESS_PREFIX=(taskset -c "$(cpus_slice 5 2)")
    # Enforce the 4-CPU Postgres budget as at most 4 cores at every instant:
    # CFS quota alone can burst over 4 cores inside a sub-second sampling
    # window. Reserve four dedicated logical CPUs for Postgres from the cores
    # left after CA/mocks/harness, preferring distinct physical threads when
    # the host exposes SMT siblings (otherwise 4 logical CPUs still cap peak
    # CPU at four cores).
    PG_CPUS="$(python3 - "$CPUS_OUT" <<'PY'
import sys
cpus = [int(x) for x in sys.argv[1].split()]
assigned = set(cpus[:7])  # CA 4, mock 1, harness 2
remaining = [c for c in cpus if c not in assigned]
def sibling_key(cpu):
    try:
        with open(f"/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list") as f:
            return f.read().strip()
    except OSError:
        return str(cpu)
chosen, seen = [], set()
for cpu in remaining:
    if len(chosen) >= 4:
        break
    key = sibling_key(cpu)
    if key not in seen:
        chosen.append(cpu)
        seen.add(key)
for cpu in remaining:
    if len(chosen) >= 4:
        break
    if cpu not in chosen:
        chosen.append(cpu)
print(",".join(str(c) for c in chosen[:4]))
PY
)"
    if [ -n "$PG_CPUS" ]; then
      PG_CPU_ARGS+=(--cpuset-cpus "$PG_CPUS")
      log "Postgres pinned to dedicated CPUs $PG_CPUS with 4-CPU quota"
    fi
  else
    # CI runs without the local CA/harness affinity split, but both mock
    # services still share one allowed CPU so their combined CPU budget (1 core)
    # is enforced by affinity as well as GOMAXPROCS=1/sampler assertion.
    mock_idx=0
    if [ "${#ALL_CPUS[@]}" -ge 2 ]; then
      mock_idx=1
    fi
    MOCK_PREFIX=(taskset -c "${ALL_CPUS[$mock_idx]}")
  fi
else
  log "taskset not available; mock CPU affinity pinning is skipped on this host"
fi
# Mock services share one 1-CPU budget and a combined <=512MiB RSS budget.
# Each process gets a 192MiB Go soft memory limit (combined 384MiB target) and
# the sampler asserts their combined RSS stays <=512MiB (mocks=pid:a,b).
MOCK_GOMEMLIMIT="192MiB"
if [ "${#MOCK_PREFIX[@]}" -gt 0 ]; then
  log "mock services share CPU affinity (${MOCK_PREFIX[*]}), GOMEMLIMIT=${MOCK_GOMEMLIMIT} each (combined 384MiB soft limit; sampler cap 512MiB)"
fi

log "starting local Postgres (data=$WORK/postgres-data, port=$PG_PORT)"
docker run -d --name "$PG_NAME" \
  --publish "127.0.0.1:${PG_PORT}:5432" \
  --memory=3g --memory-swap=3g "${PG_CPU_ARGS[@]}" \
  --env-file "$WORK/pg.env" \
  --mount "type=bind,source=$WORK/postgres-data,target=/var/lib/postgresql/data" \
  postgres:16-alpine \
  "${PG_TUNE[@]}" \
  >/dev/null
PG_STARTED=1
deadline=$((SECONDS + 60))
until docker exec "$PG_NAME" psql -U sshca -d sshca -Atc 'SELECT 1' >/dev/null 2>&1; do
  [ "$SECONDS" -lt "$deadline" ] || fail "Postgres did not become ready"
  sleep 0.5
done

log "starting mock OpenBao and mock IdP"
MOCK_OPENBAO_LISTEN_ADDR="127.0.0.1:${OPENBAO_PORT}" \
MOCK_OPENBAO_TOKEN_FILE="$WORK/openbao-secret/openbao-token" \
MOCK_OPENBAO_DATA_DIR="$WORK/mocks/openbao" \
MOCK_OPENBAO_KEY_NAME=ca \
  env GOMAXPROCS=1 GOMEMLIMIT="${MOCK_GOMEMLIMIT}" "${MOCK_PREFIX[@]}" "$BIN_DIR/ca-mock-openbao" \
  >"$WORK/logs/mock-openbao.log" 2>&1 &
OPENBAO_PID=$!
MOCK_IDP_LISTEN_ADDR="127.0.0.1:${IDP_PORT}" \
MOCK_IDP_TOKEN_FILE="$WORK/idp-secret/idp-token" \
MOCK_IDP_GROUPS=team-a \
MOCK_IDP_CMDB_GROUPS=dev \
MOCK_IDP_VALUES=environment=compose-dev \
  env GOMAXPROCS=1 GOMEMLIMIT="${MOCK_GOMEMLIMIT}" "${MOCK_PREFIX[@]}" "$BIN_DIR/ca-mock-idp" \
  >"$WORK/logs/mock-idp.log" 2>&1 &
IDP_PID=$!
deadline=$((SECONDS + 30))
until curl -fsS --max-time 2 "http://127.0.0.1:${OPENBAO_PORT}/dev/ca.pub" -o "$WORK/openbao-ca.pub" 2>/dev/null; do
  [ "$SECONDS" -lt "$deadline" ] || fail "mock OpenBao did not start"
  sleep 0.2
done
until curl -fsS --max-time 2 "http://127.0.0.1:${IDP_PORT}/healthz" 2>/dev/null | grep -qx ok; do
  [ "$SECONDS" -lt "$deadline" ] || fail "mock IdP did not start"
  sleep 0.2
done
if [ "${#MOCK_PREFIX[@]}" -gt 0 ] && [ -r "/proc/${OPENBAO_PID}/status" ] && [ -r "/proc/${IDP_PID}/status" ]; then
  openbao_cpus="$(sed -n 's/^Cpus_allowed_list:[[:space:]]*//p' "/proc/${OPENBAO_PID}/status")"
  idp_cpus="$(sed -n 's/^Cpus_allowed_list:[[:space:]]*//p' "/proc/${IDP_PID}/status")"
  if [ -z "$openbao_cpus" ] || [ "$openbao_cpus" != "$idp_cpus" ] || [[ "$openbao_cpus" == *,* ]] || [[ "$openbao_cpus" == *-* ]]; then
    fail "mock CPU affinity assertion failed (openbao=$openbao_cpus idp=$idp_cpus)"
  fi
fi

log "applying migrations and importing the mock CA public key"
"$BIN_DIR/ca-migrate" >"$WORK/logs/migrate.log" 2>&1 || fail "ca-migrate failed"
key_status=0
"$BIN_DIR/ca-admin" key add --key-id loadtest-ca --public-key-file "$WORK/openbao-ca.pub" \
  --actor loadtest-bootstrap --reason "loadtest CA key" >"$WORK/logs/bootstrap.log" 2>&1 || key_status=$?
if [ "$key_status" != "0" ] && [ "$key_status" != "3" ]; then
  cat "$WORK/logs/bootstrap.log" >&2 || true
  fail "ca-admin key add failed (exit $key_status)"
fi

TOKEN_SECRET="$(cat "$WORK/runtime/token-hmac-secret")"
OPENBAO_TOKEN="$(cat "$WORK/openbao-secret/openbao-token")"
IDP_TOKEN="$(cat "$WORK/idp-secret/idp-token")"
SSHCA_LISTEN_ADDR="127.0.0.1:${CA_PORT}" \
SSHCA_DATABASE_URL="$SSHCA_DATABASE_URL" \
SSHCA_TLS_CERT_FILE="$WORK/runtime/tls.crt" \
SSHCA_TLS_KEY_FILE="$WORK/runtime/tls.key" \
SSHCA_DEVICE_CA_CERT_FILE="$WORK/runtime/device-ca.crt" \
SSHCA_DEVICE_CA_KEY_FILE="$WORK/runtime/device-ca.key" \
SSHCA_TOKEN_HMAC_SECRET="$TOKEN_SECRET" \
SSHCA_SIGNER_BACKEND=openbao-transit \
SSHCA_SIGNER_KEY_ID=loadtest-ca \
SSHCA_OPENBAO_ADDRESS="http://127.0.0.1:${OPENBAO_PORT}" \
SSHCA_OPENBAO_MOUNT=transit \
SSHCA_OPENBAO_KEY_NAME=ca \
SSHCA_OPENBAO_TOKEN="$OPENBAO_TOKEN" \
SSHCA_POLICY_FILE="$ROOT/deploy/compose/policy.yaml" \
SSHCA_POLICY_ATTRIBUTE_URL="http://127.0.0.1:${IDP_PORT}/v1/attributes" \
SSHCA_POLICY_ATTRIBUTE_TOKEN="$IDP_TOKEN" \
SSHCA_DEFAULT_TTL_SECONDS=300 \
SSHCA_MAX_TTL_SECONDS=3600 \
SSHCA_BREAK_GLASS_MAX_TTL_SECONDS=604800 \
SSHCA_POLL_AFTER_SECONDS=1 \
SSHCA_APPROVAL_WINDOW_SECONDS=7200 \
SSHCA_EXPIRY_INTERVAL_SECONDS=60 \
SSHCA_DEVICE_SWEEP_INTERVAL_SECONDS=3600 \
SSHCA_DEVICE_TOKEN_TTL_SECONDS=7200 \
SSHCA_APPROVER_TOKEN_TTL_SECONDS=7200 \
  env GOMAXPROCS=4 GOMEMLIMIT=1280MiB "${CA_PREFIX[@]}" "$BIN_DIR/ca-service" \
  >"$WORK/logs/ca.log" 2>&1 &
CA_PID=$!
unset TOKEN_SECRET OPENBAO_TOKEN IDP_TOKEN
deadline=$((SECONDS + 60))
until curl -fsS --max-time 3 --cacert "$WORK/runtime/server-ca.pem" "https://127.0.0.1:${CA_PORT}/healthz" 2>/dev/null | grep -qx ok &&
      curl -fsS --max-time 3 --cacert "$WORK/runtime/server-ca.pem" "https://127.0.0.1:${CA_PORT}/readyz" 2>/dev/null | grep -qx ready; do
  [ "$SECONDS" -lt "$deadline" ] || fail "CA did not become ready"
  sleep 0.3
done

PG_PID="$(docker inspect -f '{{.State.Pid}}' "$PG_NAME")"

# TempDirs are local temporary keys, logs and staging only; evidence/WORM
# under --evidence-dir is archived output (not temporary scratch) and free
# space is still sampled on the local work filesystem (tuned /data locally).
TEMP_ARGS=(
  --temp-dir "$WORK/runtime"
  --temp-dir "$WORK/logs"
  --temp-dir "$WORK/mocks"
  --temp-dir "$WORK/run"
  --temp-dir "$WORK/postgres-secret"
  --temp-dir "$WORK/openbao-secret"
  --temp-dir "$WORK/idp-secret"
)

log "running ca-loadtest profile=$PROFILE"
HARNESS_ARGS=(
  run
  --profile "$PROFILE"
  --ca-url "https://127.0.0.1:${CA_PORT}"
  --server-ca "$WORK/runtime/server-ca.pem"
  --device-ca-cert "$WORK/runtime/device-ca.crt"
  --device-ca-key "$WORK/runtime/device-ca.key"
  --token-hmac-secret-file "$WORK/runtime/token-hmac-secret"
  --evidence-dir "$EVID"
  --work-dir "$WORK"
  --admin-bin "$BIN_DIR/ca-admin"
  --log-file "$WORK/logs/ca.log"
  --log-file "$WORK/logs/mock-openbao.log"
  --log-file "$WORK/logs/mock-idp.log"
  --git-commit "$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"
  --contract-tag "$CONTRACT_TAG"
  --postgres-data-dir "$WORK/postgres-data"
  --postgres-data-container "$PG_NAME"
  --free-space-path "$WORK"
  --component "postgres=pid:${PG_PID}"
  --component "ca=pid:${CA_PID}"
  --component "mocks=pid:${OPENBAO_PID},${IDP_PID}"
  --component "harness=self"
  "${TEMP_ARGS[@]}"
)
[ -n "$ROUNDS" ] && HARNESS_ARGS+=(--rounds "$ROUNDS")
[ "$QUIET" = "1" ] && HARNESS_ARGS+=(--quiet)
set +e
env GOMAXPROCS=2 GOMEMLIMIT=1280MiB "${HARNESS_PREFIX[@]}" "$BIN_DIR/ca-loadtest" "${HARNESS_ARGS[@]}"
HARNESS_STATUS=$?
set -e
exit "$HARNESS_STATUS"
