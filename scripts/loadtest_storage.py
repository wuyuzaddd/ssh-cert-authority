#!/usr/bin/env python3
"""Deterministic local storage path validation and metadata for the load harness.

The contract performance baseline (contract-v1.5.3 §1.2/§3) permits local
ext2/ext3/ext4 (VMware VM local ext4 reference) and legacy local ZFS `/data`,
and forbids `/var/tmp`, NAS/SMB/network, tmpfs/overlay/fuse and other
non-local/unsupported filesystems. This helper validates local paths *before*
creating anything on them, records resolved paths/filesystem/free-space facts,
and runs a short, cleaned-up local IO probe. CI mode deliberately keeps the
runner temporary/workspace behavior without local filesystem validation.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import shlex
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

SCHEMA_VERSION = 1
DEFAULT_LOCAL_ROOT = "/data/sshca-loadtest"
ALLOWED_FILESYSTEMS = frozenset({"ext2", "ext3", "ext4", "ext2/ext3", "zfs"})
FORBIDDEN_PREFIXES = ("/var/tmp",)
FSYNC_SAMPLES = 20
IO_BLOCK_BYTES = 4096
SEQUENTIAL_BYTES = 64 * 1024 * 1024


class StorageError(Exception):
    """Fail-closed local storage validation or probe error."""


def normalized_fs_type(raw: str) -> str:
    value = (raw or "").strip().lower()
    aliases = {
        "ext2/ext3": "ext2/ext3",
        "ext3/ext2": "ext2/ext3",
        "ext4": "ext4",
        "ext3": "ext3",
        "ext2": "ext2",
        "zfs": "zfs",
    }
    return aliases.get(value, value)


def probe_fs_type(path: str) -> str:
    """Return the filesystem type reported by GNU stat for an existing path."""
    try:
        result = subprocess.run(
            ["stat", "-f", "-c", "%T", "--", path],
            check=True,
            capture_output=True,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        raise StorageError(f"unable to determine filesystem type for {path}: {exc}") from exc
    value = normalized_fs_type(result.stdout)
    if not value:
        raise StorageError(f"filesystem type probe returned empty output for {path}")
    return value


def is_forbidden_path(path: str) -> bool:
    candidate = os.path.normpath(path)
    return any(candidate == prefix or candidate.startswith(prefix + "/") for prefix in FORBIDDEN_PREFIXES)


def allowed_filesystem(fs_type: str) -> bool:
    return normalized_fs_type(fs_type) in ALLOWED_FILESYSTEMS


def _path_writable(path: str) -> bool:
    try:
        st = os.stat(path)
    except OSError:
        return False
    if not os.path.isdir(path):
        return False
    # Root can bypass mode bits, so a chmod 0555 directory must still be
    # treated as unwritable for deterministic validation.
    if (st.st_mode & 0o222) == 0:
        return False
    return os.access(path, os.W_OK | os.X_OK)


def _stat_device(path: str) -> int:
    return int(os.stat(path).st_dev)


def _free_bytes(path: str) -> tuple[int, bool]:
    try:
        st = os.statvfs(path)
        value = int(st.f_bavail) * int(st.f_frsize)
        return value, value > 0
    except OSError:
        return 0, False


def _resolve_existing(raw_path: str) -> str:
    if not raw_path:
        raise StorageError("empty storage path")
    try:
        resolved = os.path.realpath(raw_path, strict=True)
    except OSError as exc:
        raise StorageError(f"storage path {raw_path} does not exist or cannot be resolved: {exc}") from exc
    if not os.path.exists(resolved):
        raise StorageError(f"storage path {raw_path} resolved to missing path {resolved}")
    return resolved


def validate_local_path(
    raw_path: str,
    *,
    kind: str,
    require_dir: bool = True,
    fs_probe: Callable[[str], str] | None = None,
    writable_check: Callable[[str], bool] = _path_writable,
) -> dict[str, Any]:
    """Validate one local path against the deterministic allow/deny matrix.

    Pure path/FS validation with injectable probes so tests can exercise the
    full filesystem-type matrix without privileged mounts.
    """
    if fs_probe is None:
        fs_probe = probe_fs_type
    if not raw_path:
        raise StorageError(f"{kind} path is empty")
    raw_norm = os.path.normpath(raw_path)
    if is_forbidden_path(raw_norm):
        raise StorageError(
            f"forbidden {kind} path {raw_path}: {raw_norm} is under /var/tmp; "
            "use a local ext2/ext3/ext4 or zfs path"
        )
    resolved = _resolve_existing(raw_path)
    if is_forbidden_path(resolved):
        raise StorageError(
            f"forbidden {kind} path {raw_path}: resolves to {resolved} under /var/tmp; "
            "use a local ext2/ext3/ext4 or zfs path"
        )
    if require_dir and not os.path.isdir(resolved):
        raise StorageError(f"{kind} path {raw_path} (resolved {resolved}) is not a directory")
    if not writable_check(resolved):
        raise StorageError(f"{kind} path {raw_path} (resolved {resolved}) is missing or not writable")
    fs_type = normalized_fs_type(fs_probe(resolved))
    if not allowed_filesystem(fs_type):
        allowed = ", ".join(sorted(ALLOWED_FILESYSTEMS))
        raise StorageError(
            f"forbidden {kind} filesystem type '{fs_type}' for {raw_path} (resolved {resolved}); "
            f"allowed local filesystems: {allowed}"
        )
    return {"raw_path": raw_norm, "path": resolved, "filesystem": fs_type}


def validate_local_root(raw_root: str, *, root_override: bool, fs_probe: Callable[[str], str] | None = None,
                        writable_check: Callable[[str], bool] = _path_writable) -> dict[str, Any]:
    if fs_probe is None:
        fs_probe = probe_fs_type
    try:
        return validate_local_path(raw_root, kind="local root", fs_probe=fs_probe, writable_check=writable_check)
    except StorageError as exc:
        if root_override:
            raise
        raise StorageError(
            f"default local root {raw_root} is unavailable/invalid ({exc}); create it on a local "
            f"ext2/ext3/ext4 or zfs volume or set SSHCA_LOADTEST_LOCAL_ROOT to an allowed local path "
            f"(for example /home/<user>/sshca-loadtest)"
        ) from exc


def _reject_child_symlinks(root: str, *, raw_path: str, kind: str) -> None:
    """Reject any pre-existing symlink inside an explicit local directory.

    Walk without following symlinks and fail before any workload writes so a
    child link such as postgres-data -> /var/tmp, logs -> NAS or round-* ->
    another filesystem cannot bypass the local path matrix.
    """
    for current, dirs, files in os.walk(root, followlinks=False):
        for name in list(dirs) + list(files):
            candidate = os.path.join(current, name)
            if os.path.islink(candidate):
                try:
                    target = os.readlink(candidate)
                except OSError:
                    target = "<unreadable>"
                raise StorageError(
                    f"forbidden symlink inside explicit {kind} {raw_path}: {candidate} -> {target}"
                )


def validate_explicit_local_dir(raw_path: str, *, kind: str, fs_probe: Callable[[str], str] | None = None,
                                writable_check: Callable[[str], bool] = _path_writable) -> dict[str, Any]:
    # Explicit --workdir/--evidence-dir targets must already exist and be valid;
    # missing/unwritable/forbidden targets and child symlinks fail closed before
    # any creation or workload write.
    if fs_probe is None:
        fs_probe = probe_fs_type
    info = validate_local_path(raw_path, kind=kind, fs_probe=fs_probe, writable_check=writable_check)
    _reject_child_symlinks(info["path"], raw_path=raw_path, kind=kind)
    return info


def compare_reference(path_info: dict[str, Any], reference_info: dict[str, Any]) -> bool:
    """Return True when path is off the reference root's filesystem/device."""
    return path_info.get("device") != reference_info.get("device")


def _nearest_existing(path: str) -> str:
    candidate = os.path.abspath(path)
    while not os.path.exists(candidate):
        parent = os.path.dirname(candidate)
        if parent == candidate:
            break
        candidate = parent
    return candidate


def _ensure_default_dir(raw_path: str, *, kind: str, root_info: dict[str, Any],
                        fs_probe: Callable[[str], str] | None = None,
                        writable_check: Callable[[str], bool] = _path_writable,
                        created_paths: list[str] | None = None) -> dict[str, Any]:
    """Validate a default subdirectory under the validated root, creating only
    under that safe root after checking existing components."""
    normalized = os.path.normpath(raw_path)
    if is_forbidden_path(normalized):
        raise StorageError(f"forbidden {kind} path {raw_path}: under /var/tmp")
    if os.path.lexists(normalized):
        return validate_local_path(raw_path, kind=kind, fs_probe=fs_probe, writable_check=writable_check)
    parent = os.path.dirname(normalized)
    if not os.path.exists(parent):
        parent = _nearest_existing(normalized)
    if not writable_check(parent):
        raise StorageError(f"{kind} parent {parent} for {raw_path} is missing or not writable")
    try:
        os.makedirs(normalized, mode=0o750, exist_ok=True)
        if created_paths is not None:
            created_paths.append(normalized)
    except OSError as exc:
        raise StorageError(f"unable to create {kind} {raw_path} under validated local root: {exc}") from exc
    return validate_local_path(raw_path, kind=kind, fs_probe=fs_probe, writable_check=writable_check)


def _path_record(path_info: dict[str, Any], *, explicit: bool, reference_info: dict[str, Any] | None,
                 free_bytes_override: int | None = None) -> dict[str, Any]:
    free_bytes, free_valid = _free_bytes(path_info["path"])
    if free_bytes_override is not None:
        free_bytes = free_bytes_override
        free_valid = free_bytes > 0
    try:
        device = _stat_device(path_info["path"])
    except OSError:
        device = 0
    # The reference root itself is by definition never off-reference. Only
    # work/evidence paths are compared against the reference record's device.
    off_reference = False if reference_info is None else compare_reference(
        {"device": device}, reference_info)
    return {
        "path": path_info["path"],
        "raw_path": path_info["raw_path"],
        "filesystem": path_info["filesystem"],
        "device": device,
        "free_bytes": free_bytes,
        "free_bytes_valid": free_valid,
        "explicit": explicit,
        "off_reference": off_reference,
    }


def _remove_created_paths(paths: list[str]) -> None:
    for path in reversed(paths):
        try:
            if os.path.islink(path) or os.path.isfile(path):
                os.unlink(path)
            elif os.path.isdir(path):
                shutil.rmtree(path)
        except FileNotFoundError:
            pass
        except OSError:
            pass


def percentile(sorted_values: list[float], fraction: float) -> float:
    if not sorted_values:
        return 0.0
    rank = max(1, math.ceil(fraction * len(sorted_values)))
    return sorted_values[min(rank, len(sorted_values)) - 1]


def run_io_probe(target_dir: str) -> dict[str, Any]:
    """Run a short fsync/sequential probe on target_dir and remove its file."""
    probe_path = ""
    try:
        fd, probe_path = tempfile.mkstemp(prefix=".storage-probe-", dir=target_dir)
        fsync_samples: list[float] = []
        block = b"\0" * IO_BLOCK_BYTES
        with os.fdopen(fd, "r+b", buffering=0) as handle:
            for _ in range(FSYNC_SAMPLES):
                handle.seek(0)
                handle.write(block)
                handle.flush()
                start = time.perf_counter()
                os.fsync(handle.fileno())
                fsync_samples.append((time.perf_counter() - start) * 1000.0)

            chunk = b"\0" * (1024 * 1024)
            write_start = time.perf_counter()
            remaining = SEQUENTIAL_BYTES
            while remaining > 0:
                size = min(remaining, len(chunk))
                handle.write(chunk[:size])
                remaining -= size
            handle.flush()
            write_seconds = time.perf_counter() - write_start

            fdatasync_start = time.perf_counter()
            if hasattr(os, "fdatasync"):
                os.fdatasync(handle.fileno())
            else:
                os.fsync(handle.fileno())
            fdatasync_seconds = time.perf_counter() - fdatasync_start
        total_seconds = write_seconds + fdatasync_seconds
        samples_sorted = sorted(fsync_samples)
        sequential_mib = SEQUENTIAL_BYTES / (1024.0 * 1024.0)
        result = {
            "target": target_dir,
            "fsync_4k": {
                "samples": len(fsync_samples),
                "p50_ms": round(statistics.median(samples_sorted), 4),
                "p95_ms": round(percentile(samples_sorted, 0.95), 4),
                "max_ms": round(samples_sorted[-1], 4),
            },
            "sequential": {
                "bytes": SEQUENTIAL_BYTES,
                "write_seconds": round(write_seconds, 6),
                "fdatasync_seconds": round(fdatasync_seconds, 6),
                "total_seconds": round(total_seconds, 6),
                "mib_per_second": round(sequential_mib / total_seconds, 3) if total_seconds > 0 else 0.0,
            },
        }
    finally:
        if probe_path:
            try:
                os.unlink(probe_path)
            except FileNotFoundError:
                pass
    if os.path.exists(probe_path):
        raise StorageError(f"IO probe file was not removed: {probe_path}")
    result["probe_file_removed"] = True
    return result


def _write_metadata(path: str, metadata: dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(path), mode=0o750, exist_ok=True)
    tmp = f"{path}.tmp-{os.getpid()}"
    try:
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(metadata, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    finally:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass


def prepare_local(*, root_raw: str, root_override: bool, profile: str, stamp: str,
                  workdir_raw: str | None, evidence_raw: str | None,
                  fs_probe: Callable[[str], str] | None = None,
                  writable_check: Callable[[str], bool] = _path_writable) -> dict[str, Any]:
    if fs_probe is None:
        fs_probe = probe_fs_type
    root_info = validate_local_root(root_raw, root_override=root_override, fs_probe=fs_probe,
                                    writable_check=writable_check)
    reference_info = root_info
    explicit_records: dict[str, dict[str, Any]] = {}
    if workdir_raw:
        explicit_records["workdir"] = validate_explicit_local_dir(
            workdir_raw, kind="workdir", fs_probe=fs_probe, writable_check=writable_check)
    if evidence_raw:
        explicit_records["evidence_dir"] = validate_explicit_local_dir(
            evidence_raw, kind="evidence directory", fs_probe=fs_probe, writable_check=writable_check)
    work_base = os.path.join(root_info["path"], "work")
    evidence_base = os.path.join(root_info["path"], "evidence")
    created_paths: list[str] = []
    try:
        # Pre-validate existing default directory paths/symlinks before creating
        # any new per-run directory so forbidden paths fail before FS changes.
        for candidate, kind in (
            (work_base, "work directory root"),
            (evidence_base, "evidence directory root"),
            (os.path.join(evidence_base, f"{profile}-{stamp}"), "evidence directory"),
        ):
            if os.path.lexists(candidate):
                validate_local_path(candidate, kind=kind, fs_probe=fs_probe,
                                    writable_check=writable_check)
        if "workdir" not in explicit_records:
            _ensure_default_dir(work_base, kind="work directory root", root_info=root_info,
                                fs_probe=fs_probe, writable_check=writable_check,
                                created_paths=created_paths)
        if "evidence_dir" not in explicit_records:
            _ensure_default_dir(evidence_base, kind="evidence directory root", root_info=root_info,
                                fs_probe=fs_probe, writable_check=writable_check,
                                created_paths=created_paths)

        # Create the per-run work/evidence directories only after root validation.
        if "workdir" in explicit_records:
            work_info = explicit_records["workdir"]
        else:
            work_path = tempfile.mkdtemp(prefix=f"{profile}.", dir=work_base)
            created_paths.append(work_path)
            work_info = validate_local_path(work_path, kind="workdir", fs_probe=fs_probe,
                                            writable_check=writable_check)
        if "evidence_dir" in explicit_records:
            evidence_info = explicit_records["evidence_dir"]
        else:
            evidence_path = os.path.join(evidence_base, f"{profile}-{stamp}")
            evidence_info = _ensure_default_dir(evidence_path, kind="evidence directory", root_info=root_info,
                                                fs_probe=fs_probe, writable_check=writable_check,
                                                created_paths=created_paths)

        # Run the IO probe before creating logs/metadata and clean up newly
        # created default work/evidence paths if the probe or later writing fails.
        try:
            io_probe = run_io_probe(work_info["path"])
        except Exception as exc:
            raise StorageError(f"local IO probe failed on {work_info['path']}: {exc}") from exc

        reference_record = _path_record(reference_info, explicit=root_override, reference_info=None)
        reference_record["off_reference"] = False
        local_root_record = dict(reference_record)
        work_record = _path_record(work_info, explicit="workdir" in explicit_records,
                                   reference_info={"device": reference_record["device"]})
        evidence_record = _path_record(evidence_info, explicit="evidence_dir" in explicit_records,
                                       reference_info={"device": reference_record["device"]})
        notes: list[str] = []
        for kind, record in (("workdir", work_record), ("evidence directory", evidence_record)):
            if record["off_reference"]:
                notes.append(
                    f"explicit {kind} {record['path']} (filesystem {record['filesystem']}, device {record['device']}) "
                    f"is on a different local filesystem than reference local root {reference_record['path']} "
                    f"(filesystem {reference_record['filesystem']}, device {reference_record['device']}); "
                    "accepted as an allowed local path (off-reference local storage)"
                )
        logs_dir = os.path.join(evidence_info["path"], "logs")
        if not os.path.lexists(logs_dir):
            os.makedirs(logs_dir, mode=0o750, exist_ok=True)
            created_paths.append(logs_dir)
        metadata = {
            "schema_version": SCHEMA_VERSION,
            "mode": "local",
            "validated": True,
            "reference_root": reference_record,
            "local_root": local_root_record,
            "workdir": work_record,
            "evidence_dir": evidence_record,
            "free_bytes_at_start": work_record["free_bytes"],
            "off_reference": bool(work_record["off_reference"] or evidence_record["off_reference"]),
            "notes": notes,
            "io_probe": io_probe,
        }
    except Exception as exc:
        _remove_created_paths(created_paths)
        if isinstance(exc, StorageError):
            raise
        raise StorageError(f"local storage preparation failed: {exc}") from exc
    return {
        "plan": {
            "LOCAL_ROOT": local_root_record["path"],
            "REFERENCE_ROOT": reference_record["path"],
            "WORK": work_record["path"],
            "EVID": evidence_record["path"],
            "WORK_EXPLICIT": 1 if "workdir" in explicit_records else 0,
            "EVID_EXPLICIT": 1 if "evidence_dir" in explicit_records else 0,
        },
        "metadata": metadata,
        "cleanup_paths": created_paths,
    }


def _best_effort_path_info(raw_path: str) -> dict[str, Any]:
    path = os.path.realpath(raw_path)
    try:
        fs_type = probe_fs_type(path)
    except StorageError:
        fs_type = "unknown"
    free_bytes, free_valid = _free_bytes(path)
    try:
        device = _stat_device(path)
    except OSError:
        device = 0
    return {
        "path": path,
        "raw_path": os.path.normpath(raw_path),
        "filesystem": fs_type,
        "device": device,
        "free_bytes": free_bytes,
        "free_bytes_valid": free_valid,
        "explicit": False,
        "off_reference": False,
    }


def prepare_ci(*, repo_root: str, profile: str, stamp: str, workdir_raw: str | None,
               evidence_raw: str | None) -> dict[str, Any]:
    """Keep existing CI runner temp/workspace behavior without local Fs validation."""
    runner_temp = os.environ.get("RUNNER_TEMP") or os.environ.get("TMPDIR") or "/tmp"
    if workdir_raw:
        os.makedirs(workdir_raw, exist_ok=True)
        work_path = workdir_raw
        work_explicit = 1
    else:
        work_path = tempfile.mkdtemp(prefix=f"sshca-loadtest.{profile}.", dir=runner_temp)
        work_explicit = 0
    if evidence_raw:
        evidence_path = evidence_raw
        evid_explicit = 1
    else:
        evidence_path = os.path.join(repo_root, "loadtest-evidence", f"{profile}-{stamp}")
        evid_explicit = 0
    os.makedirs(os.path.join(evidence_path, "logs"), mode=0o750, exist_ok=True)
    work_abs = os.path.realpath(work_path)
    evidence_abs = os.path.realpath(evidence_path)
    work_record = _best_effort_path_info(work_abs)
    evidence_record = _best_effort_path_info(evidence_abs)
    work_record["explicit"] = bool(work_explicit)
    evidence_record["explicit"] = bool(evid_explicit)
    try:
        io_probe = run_io_probe(work_abs)
    except Exception as exc:
        # Conservative fail-closed metadata on probe failure: do not claim the
        # probe file was removed when the probe did not complete.
        io_probe = {"target": work_abs, "probe_file_removed": False, "error": str(exc)}
    metadata = {
        "schema_version": SCHEMA_VERSION,
        "mode": "ci",
        "validated": False,
        "reference_root": work_record,
        "local_root": {"path": "", "raw_path": "", "filesystem": "", "device": 0,
                       "free_bytes": 0, "free_bytes_valid": False, "explicit": False,
                       "off_reference": False},
        "workdir": work_record,
        "evidence_dir": evidence_record,
        "free_bytes_at_start": work_record["free_bytes"],
        "off_reference": False,
        "notes": [],
        "io_probe": io_probe,
    }
    return {
        "plan": {
            "LOCAL_ROOT": "",
            "REFERENCE_ROOT": "",
            "WORK": work_abs,
            "EVID": evidence_abs,
            "WORK_EXPLICIT": work_explicit,
            "EVID_EXPLICIT": evid_explicit,
        },
        "metadata": metadata,
    }


def _shell_plan(plan: dict[str, Any]) -> str:
    return "\n".join(f"{key}={shlex.quote(str(value))}" for key, value in plan.items()) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    prepare = sub.add_parser("prepare", help="validate/plan local storage, create dirs, probe, write metadata")
    prepare.add_argument("--mode", choices=("local", "ci"), required=True)
    prepare.add_argument("--root", default="")
    prepare.add_argument("--root-override", type=int, choices=(0, 1), default=0)
    prepare.add_argument("--repo-root", default="")
    prepare.add_argument("--profile", required=True)
    prepare.add_argument("--stamp", required=True)
    prepare.add_argument("--workdir", default="")
    prepare.add_argument("--evidence-dir", default="")

    notes = sub.add_parser("notes", help="print metadata notes line by line")
    notes.add_argument("--metadata", required=True)

    args = parser.parse_args(argv)
    try:
        if args.command == "prepare":
            if args.mode == "local":
                result = prepare_local(
                    root_raw=args.root,
                    root_override=bool(args.root_override),
                    profile=args.profile,
                    stamp=args.stamp,
                    workdir_raw=args.workdir or None,
                    evidence_raw=args.evidence_dir or None,
                )
            else:
                result = prepare_ci(
                    repo_root=args.repo_root,
                    profile=args.profile,
                    stamp=args.stamp,
                    workdir_raw=args.workdir or None,
                    evidence_raw=args.evidence_dir or None,
                )
            metadata_path = os.path.join(result["plan"]["EVID"], "storage-environment.json")
            try:
                _write_metadata(metadata_path, result["metadata"])
            except Exception:
                if args.mode == "local":
                    _remove_created_paths(result.get("cleanup_paths", []))
                raise
            sys.stdout.write(_shell_plan(result["plan"]))
            return 0
        if args.command == "notes":
            with open(args.metadata, "r", encoding="utf-8") as handle:
                data = json.load(handle)
            for note in data.get("notes", []):
                print(note)
            return 0
    except (StorageError, OSError, ValueError) as exc:
        print(f"loadtest_storage: {exc}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
