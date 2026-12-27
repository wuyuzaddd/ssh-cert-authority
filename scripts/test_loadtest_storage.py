#!/usr/bin/env python3
"""Deterministic regression tests for scripts/loadtest_storage.py (T169)."""

from __future__ import annotations

import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
HELPER = ROOT / "scripts/loadtest_storage.py"
LOADTEST = ROOT / "scripts/loadtest.sh"

sys.dont_write_bytecode = True


def load_helper():
    spec = importlib.util.spec_from_file_location("loadtest_storage", HELPER)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class LocalPathMatrixTest(unittest.TestCase):
    def setUp(self) -> None:
        self.helper = load_helper()
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "root"
        self.root.mkdir()

    def tearDown(self) -> None:
        for path in Path(self.tmp.name).rglob("*"):
            try:
                if path.is_dir() and not path.is_symlink():
                    path.chmod(0o755)
            except OSError:
                pass
        self.tmp.cleanup()

    def test_vm_ext4_root_accepted_without_false_off_reference_warning(self) -> None:
        info = self.helper.validate_local_root(str(self.root), root_override=True,
                                               fs_probe=lambda _: "ext2/ext3")
        self.assertEqual(info["path"], str(self.root.resolve()))
        self.assertEqual(info["filesystem"], "ext2/ext3")
        result = self.helper.prepare_local(
            root_raw=str(self.root), root_override=True, profile="stage2-50k",
            stamp="20261220T000000Z", workdir_raw=None, evidence_raw=None,
            fs_probe=lambda _: "ext2/ext3")
        plan = result["plan"]
        metadata = result["metadata"]
        self.assertEqual(plan["WORK_EXPLICIT"], 0)
        self.assertEqual(plan["EVID_EXPLICIT"], 0)
        self.assertTrue(Path(plan["WORK"]).is_dir())
        self.assertTrue(Path(plan["EVID"]).is_dir())
        self.assertIn("/work/stage2-50k.", plan["WORK"])
        self.assertIn("/evidence/stage2-50k-", plan["EVID"])
        self.assertEqual(metadata["mode"], "local")
        self.assertTrue(metadata["validated"])
        self.assertFalse(metadata["off_reference"])
        self.assertEqual(metadata["notes"], [])
        for key in ("reference_root", "local_root", "workdir", "evidence_dir"):
            self.assertFalse(metadata[key]["off_reference"], f"{key} falsely off-reference: {metadata[key]}")
        self.assertEqual(metadata["reference_root"]["filesystem"], "ext2/ext3")
        self.assertEqual(metadata["workdir"]["filesystem"], "ext2/ext3")
        self.assertEqual(metadata["evidence_dir"]["filesystem"], "ext2/ext3")
        self.assertGreater(metadata["free_bytes_at_start"], 0)
        self.assertTrue(metadata["io_probe"]["probe_file_removed"])
        self.assertEqual(metadata["io_probe"]["fsync_4k"]["samples"], 20)
        self.assertEqual(metadata["io_probe"]["sequential"]["bytes"], 64 << 20)
        leftovers = list(Path(plan["WORK"]).glob(".storage-probe-*"))
        self.assertEqual(leftovers, [])

    def test_legacy_zfs_and_all_ext_families_accepted(self) -> None:
        for fs_type in ("zfs", "ext2", "ext3", "ext4", "ext2/ext3"):
            with self.subTest(fs_type=fs_type):
                info = self.helper.validate_local_root(str(self.root), root_override=True,
                                                       fs_probe=lambda _p, v=fs_type: v)
                self.assertEqual(info["filesystem"], self.helper.normalized_fs_type(fs_type))
        self.assertEqual(self.helper.DEFAULT_LOCAL_ROOT, "/data/sshca-loadtest")

    def test_forbidden_filesystems_fail_closed_before_creation(self) -> None:
        for fs_type in ("nfs", "nfs4", "cifs", "smb", "smb2", "smb3", "fuse", "fuse.sshfs",
                        "tmpfs", "overlay", "9p", "virtiofs", "ceph", "afp", "xfs"):
            with self.subTest(fs_type=fs_type):
                before = list(self.root.iterdir())
                with self.assertRaises(self.helper.StorageError) as cm:
                    self.helper.validate_local_path(str(self.root), kind="local root",
                                                    fs_probe=lambda _p, v=fs_type: v)
                message = str(cm.exception)
                self.assertIn("forbidden", message)
                self.assertIn(fs_type, message)
                self.assertEqual(list(self.root.iterdir()), before)

    def test_var_tmp_and_symlink_to_forbidden_path_rejected(self) -> None:
        with self.assertRaises(self.helper.StorageError) as cm:
            self.helper.validate_local_path("/var/tmp/t169-work", kind="workdir",
                                            fs_probe=lambda _: "ext2/ext3")
        self.assertIn("/var/tmp", str(cm.exception))
        link = Path(self.tmp.name) / "link-to-var-tmp"
        link.symlink_to("/var/tmp")
        with self.assertRaises(self.helper.StorageError) as cm:
            self.helper.validate_local_path(str(link), kind="workdir",
                                            fs_probe=lambda _: "ext2/ext3")
        self.assertIn("/var/tmp", str(cm.exception))
        # A symlink resolving onto a forbidden filesystem must also fail.
        target = Path(self.tmp.name) / "nas-target"
        target.mkdir()
        fs_link = Path(self.tmp.name) / "link-to-nas"
        fs_link.symlink_to(target)
        with self.assertRaises(self.helper.StorageError) as cm:
            self.helper.validate_local_path(str(fs_link), kind="workdir",
                                            fs_probe=lambda p: "nfs4" if p == str(target.resolve()) else "ext2/ext3")
        self.assertIn("nfs4", str(cm.exception))

    def test_missing_unwritable_and_default_root_instruction(self) -> None:
        missing = Path(self.tmp.name) / "missing"
        with self.assertRaises(self.helper.StorageError) as cm:
            self.helper.validate_local_path(str(missing), kind="workdir",
                                            fs_probe=lambda _: "ext2/ext3")
        self.assertIn("does not exist", str(cm.exception))
        with self.assertRaises(self.helper.StorageError) as cm:
            self.helper.validate_local_root(str(missing), root_override=False,
                                            fs_probe=lambda _: "ext2/ext3")
        self.assertIn("SSHCA_LOADTEST_LOCAL_ROOT", str(cm.exception))
        with self.assertRaises(self.helper.StorageError) as cm:
            self.helper.validate_local_root(str(missing), root_override=True,
                                            fs_probe=lambda _: "ext2/ext3")
        self.assertNotIn("SSHCA_LOADTEST_LOCAL_ROOT", str(cm.exception))

        unwritable = Path(self.tmp.name) / "unwritable"
        unwritable.mkdir()
        unwritable.chmod(0o555)
        try:
            with self.assertRaises(self.helper.StorageError) as cm:
                self.helper.validate_local_path(str(unwritable), kind="workdir",
                                                fs_probe=lambda _: "ext2/ext3")
            self.assertIn("not writable", str(cm.exception))
            with self.assertRaises(self.helper.StorageError):
                self.helper.prepare_local(root_raw=str(self.root), root_override=True,
                                          profile="smoke", stamp="20261220T000001Z",
                                          workdir_raw=str(unwritable), evidence_raw=None,
                                          fs_probe=lambda _: "ext2/ext3")
        finally:
            unwritable.chmod(0o755)

        with self.assertRaises(self.helper.StorageError):
            self.helper.prepare_local(root_raw=str(self.root), root_override=True,
                                      profile="smoke", stamp="20261220T000002Z",
                                      workdir_raw=str(missing), evidence_raw=None,
                                      fs_probe=lambda _: "ext2/ext3")

    def test_explicit_off_reference_local_path_accepted_with_note(self) -> None:
        work = Path(self.tmp.name) / "explicit-work"
        evidence = Path(self.tmp.name) / "explicit-evidence"
        work.mkdir()
        evidence.mkdir()
        root_path = str(self.root.resolve())
        work_path = str(work.resolve())
        evidence_path = str(evidence.resolve())

        def fake_device(path: str) -> int:
            if path.startswith(root_path) and not path.startswith(work_path) and not path.startswith(evidence_path):
                return 1001
            return 2002

        with mock.patch.object(self.helper, "_stat_device", side_effect=fake_device):
            result = self.helper.prepare_local(
                root_raw=str(self.root), root_override=True, profile="stage2-50k",
                stamp="20261220T000003Z", workdir_raw=str(work), evidence_raw=str(evidence),
                fs_probe=lambda _: "ext2/ext3")
        metadata = result["metadata"]
        self.assertFalse(metadata["reference_root"]["off_reference"])
        self.assertFalse(metadata["local_root"]["off_reference"])
        self.assertTrue(metadata["workdir"]["explicit"])
        self.assertTrue(metadata["evidence_dir"]["explicit"])
        self.assertTrue(metadata["workdir"]["off_reference"])
        self.assertTrue(metadata["evidence_dir"]["off_reference"])
        self.assertTrue(metadata["off_reference"])
        self.assertEqual(len(metadata["notes"]), 2)
        for note in metadata["notes"]:
            self.assertIn("off-reference", note)
            self.assertIn("different local filesystem", note)
        self.assertEqual(result["plan"]["WORK"], work_path)
        self.assertEqual(result["plan"]["EVID"], evidence_path)
        self.assertTrue(self.helper.compare_reference({"device": 2002}, {"device": 1001}))

    def test_cli_prepare_and_forbidden_fs_no_directories_created(self) -> None:
        fake_stat = Path(self.tmp.name) / "fakebin" / "stat"
        fake_stat.parent.mkdir()
        fake_stat.write_text('#!/bin/sh\nprintf "%s\\n" "${FAKE_FS_TYPE:-ext2/ext3}"\n', encoding="utf-8")
        fake_stat.chmod(fake_stat.stat().st_mode | stat.S_IXUSR)
        env = dict(os.environ)
        env["PATH"] = f"{fake_stat.parent}:{env['PATH']}"
        env["FAKE_FS_TYPE"] = "ext2/ext3"
        evidence = Path(self.tmp.name) / "cli-evidence"
        evidence.mkdir()
        command = [
            sys.executable, str(HELPER), "prepare", "--mode", "local",
            "--root", str(self.root), "--root-override", "1",
            "--profile", "smoke", "--stamp", "20261220T000004Z",
            "--evidence-dir", str(evidence),
        ]
        result = subprocess.run(command, env=env, capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("WORK=", result.stdout)
        self.assertIn("EVID=", result.stdout)
        metadata = json.loads((evidence / "storage-environment.json").read_text(encoding="utf-8"))
        self.assertEqual(metadata["mode"], "local")
        for key in ("reference_root", "local_root", "workdir", "evidence_dir"):
            self.assertFalse(metadata[key]["off_reference"], f"{key} falsely off-reference")
        self.assertEqual(metadata["notes"], [])
        notes = subprocess.run(
            [sys.executable, str(HELPER), "notes", "--metadata", str(evidence / "storage-environment.json")],
            capture_output=True, text=True, check=True)
        self.assertEqual(notes.stdout, "")

        # Forbidden filesystem fails before creating per-run directories.
        fresh_root = Path(self.tmp.name) / "fresh-root"
        fresh_root.mkdir()
        fresh_evidence = Path(self.tmp.name) / "fresh-evidence"
        fresh_evidence.mkdir()
        bad_env = dict(env)
        bad_env["FAKE_FS_TYPE"] = "nfs4"
        bad = subprocess.run([
            sys.executable, str(HELPER), "prepare", "--mode", "local",
            "--root", str(fresh_root), "--root-override", "1",
            "--profile", "smoke", "--stamp", "20261220T000005Z",
            "--evidence-dir", str(fresh_evidence),
        ], env=bad_env, capture_output=True, text=True, check=False)
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("forbidden", bad.stderr)
        self.assertEqual(list(fresh_root.iterdir()), [])
        self.assertEqual(list(fresh_evidence.iterdir()), [])

        # Explicit workdir/evidence with pre-existing child symlinks must fail
        # closed before writing/creating anything.
        link_work = Path(self.tmp.name) / "link-work"
        link_work.mkdir()
        (link_work / "postgres-data").symlink_to("/var/tmp")
        with self.assertRaises(self.helper.StorageError) as cm:
            self.helper.prepare_local(
                root_raw=str(self.root), root_override=True, profile="smoke",
                stamp="20261220T000010Z", workdir_raw=str(link_work), evidence_raw=None,
                fs_probe=lambda _: "ext2/ext3")
        self.assertIn("symlink", str(cm.exception))
        self.assertIn("postgres-data", str(cm.exception))
        self.assertTrue(link_work.is_dir())

        link_evid = Path(self.tmp.name) / "link-evidence"
        link_evid.mkdir()
        (link_evid / "logs").symlink_to("/var/tmp")
        before_root = list(self.root.iterdir())
        with self.assertRaises(self.helper.StorageError) as cm:
            self.helper.prepare_local(
                root_raw=str(self.root), root_override=True, profile="smoke",
                stamp="20261220T000011Z", workdir_raw=None, evidence_raw=str(link_evid),
                fs_probe=lambda _: "ext2/ext3")
        self.assertIn("symlink", str(cm.exception))
        self.assertIn("logs", str(cm.exception))
        self.assertEqual(list(self.root.iterdir()), before_root)
        self.assertTrue(link_evid.is_dir())

        # Probe failure removes newly created default per-run dirs but never
        # removes explicit workdir/evidence dirs.
        probe_root = Path(self.tmp.name) / "probe-root"
        probe_root.mkdir()
        with mock.patch.object(self.helper, "run_io_probe", side_effect=RuntimeError("probe boom")):
            with self.assertRaises(self.helper.StorageError) as cm:
                self.helper.prepare_local(
                    root_raw=str(probe_root), root_override=True, profile="smoke",
                    stamp="20261220T000012Z", workdir_raw=None, evidence_raw=None,
                    fs_probe=lambda _: "ext2/ext3")
        self.assertIn("IO probe failed", str(cm.exception))
        self.assertEqual(list(probe_root.iterdir()), [])

        explicit_work = Path(self.tmp.name) / "explicit-work-fail"
        explicit_evid = Path(self.tmp.name) / "explicit-evidence-fail"
        explicit_work.mkdir()
        explicit_evid.mkdir()
        (explicit_work / "keep").write_text("keep", encoding="utf-8")
        (explicit_evid / "keep").write_text("keep", encoding="utf-8")
        with mock.patch.object(self.helper, "run_io_probe", side_effect=RuntimeError("probe boom")):
            with self.assertRaises(self.helper.StorageError):
                self.helper.prepare_local(
                    root_raw=str(self.root), root_override=True, profile="smoke",
                    stamp="20261220T000013Z", workdir_raw=str(explicit_work),
                    evidence_raw=str(explicit_evid), fs_probe=lambda _: "ext2/ext3")
        self.assertTrue((explicit_work / "keep").is_file())
        self.assertTrue((explicit_evid / "keep").is_file())
        self.assertFalse((explicit_evid / "logs").exists())

        # Metadata-write failure after prepare cleans up newly created default
        # work/evidence dirs as well.
        write_root = Path(self.tmp.name) / "write-root"
        write_root.mkdir()
        write_evid = Path(self.tmp.name) / "write-evidence"
        write_evid.mkdir()
        with mock.patch.object(self.helper, "probe_fs_type", return_value="ext2/ext3"), \
                mock.patch.object(self.helper, "_write_metadata", side_effect=OSError("disk full")):
            rc = self.helper.main([
                "prepare", "--mode", "local", "--root", str(write_root),
                "--root-override", "1", "--profile", "smoke",
                "--stamp", "20261220T000014Z", "--evidence-dir", str(write_evid),
            ])
        self.assertEqual(rc, 1)
        self.assertEqual(list(write_root.iterdir()), [])
        self.assertEqual(list(write_evid.iterdir()), [])

    def test_cli_notes_returns_helper_off_reference_notes(self) -> None:
        metadata = Path(self.tmp.name) / "meta.json"
        metadata.write_text(json.dumps({"notes": ["note one off-reference", "note two off-reference"]}), encoding="utf-8")
        result = subprocess.run(
            [sys.executable, str(HELPER), "notes", "--metadata", str(metadata)],
            capture_output=True, text=True, check=True)
        self.assertEqual(result.stdout.splitlines(), ["note one off-reference", "note two off-reference"])

    def test_cli_ci_mode_keeps_runner_workspace_behavior(self) -> None:
        repo = Path(self.tmp.name) / "repo"
        repo.mkdir()
        work_parent = Path(self.tmp.name) / "runner-temp"
        work_parent.mkdir()
        env = dict(os.environ)
        env["RUNNER_TEMP"] = str(work_parent)
        result = subprocess.run([
            sys.executable, str(HELPER), "prepare", "--mode", "ci",
            "--repo-root", str(repo), "--profile", "smoke", "--stamp", "20261220T000006Z",
        ], env=env, capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        plan = {}
        for line in result.stdout.splitlines():
            key, value = line.split("=", 1)
            plan[key] = value
        self.assertTrue(plan["WORK"].startswith(str(work_parent.resolve()) + "/sshca-loadtest.smoke."))
        self.assertEqual(plan["EVID"], str((repo / "loadtest-evidence" / "smoke-20261220T000006Z").resolve()))
        metadata = json.loads((Path(plan["EVID"]) / "storage-environment.json").read_text(encoding="utf-8"))
        self.assertEqual(metadata["mode"], "ci")
        self.assertFalse(metadata["validated"])
        self.assertFalse(metadata["off_reference"])

        # A CI probe failure must not claim the probe file was removed.
        ci_work = Path(self.tmp.name) / "ci-explicit-work"
        ci_evid = Path(self.tmp.name) / "ci-explicit-evidence"
        ci_work.mkdir()
        ci_evid.mkdir()
        with mock.patch.object(self.helper, "run_io_probe", side_effect=RuntimeError("ci probe boom")):
            ci_result = self.helper.prepare_ci(
                repo_root=str(repo), profile="smoke", stamp="20261220T000007Z",
                workdir_raw=str(ci_work), evidence_raw=str(ci_evid))
        probe = ci_result["metadata"]["io_probe"]
        self.assertIn("ci probe boom", probe["error"])
        self.assertIs(probe["probe_file_removed"], False)

    def test_loadtest_script_invokes_helper_before_mkdir(self) -> None:
        text = LOADTEST.read_text(encoding="utf-8")
        helper_call = text.index("scripts/loadtest_storage.py")
        work_mkdir = text.index('mkdir -p "$EVID/logs"')
        self.assertLess(helper_call, work_mkdir)
        self.assertNotIn("path_on_tuned_volume", text)
        self.assertNotIn("TUNED_VOLUME", text)


if __name__ == "__main__":
    unittest.main()
