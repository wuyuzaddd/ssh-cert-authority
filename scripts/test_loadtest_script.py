#!/usr/bin/env python3
"""Regression assertions for scripts/loadtest.sh contract-v1.5.3 alignment (T169)."""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts/loadtest.sh"
MAIN_GO = ROOT / "cmd/ca-loadtest/main.go"

sys.dont_write_bytecode = True


class LoadtestScriptConfigTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.text = SCRIPT.read_text(encoding="utf-8")

    def test_bash_syntax(self) -> None:
        result = subprocess.run(["bash", "-n", str(SCRIPT)], capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_postgres_container_memory_cap_margin_under_3_5_gib_no_swap(self) -> None:
        # 3328 MiB = 3.25 GiB (3,489,660,928 B): 256 MiB margin below the
        # unchanged contract 3.5 GiB RSS budget (3,758,096,384 B), with
        # memory-swap equal to memory disabling swap. The 3584m experiment
        # measured cgroup memory.current 3,758,264,320 B > budget by 167,936 B.
        self.assertEqual(3328 * 1024 * 1024, 3489660928)
        self.assertEqual(3584 * 1024 * 1024, 3758096384)
        self.assertIn("--memory=3328m --memory-swap=3328m", self.text)
        self.assertNotIn("--memory=3584m", self.text)
        self.assertNotIn("--memory=3g", self.text)
        self.assertNotIn("--memory-swap=3g", self.text)
        self.assertNotIn("--memory=3328m --memory-swap=-1", self.text)
        self.assertIn("--cpus=4", self.text)
        self.assertIn("PG_CPU_ARGS=(--cpus=4)", self.text)
        self.assertIn("--memory=3328m --memory-swap=3328m \"${PG_CPU_ARGS[@]}\"", self.text)
        self.assertIn("3.25 GiB", self.text)
        self.assertIn("3.5 GiB", self.text)
        self.assertIn("3,758,264,320 B", self.text)
        self.assertIn("167,936 B", self.text)
        self.assertIn("3,758,096,384 B", self.text)

    def _profile_tune_block(self, profile_pattern: str) -> str:
        match = re.search(
            rf"^\s*{profile_pattern}\)\s*\n\s*PG_TUNE\+=\((.*?)\)\s*\n\s*;;",
            self.text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(match, f"PG_TUNE profile block {profile_pattern!r} not found")
        return match.group(1)

    def test_staged_wal_tune_is_contract_v153_and_durability_kept(self) -> None:
        staged = self._profile_tune_block(r"stage0-5k\|stage1-20k\|stage2-50k\|stage3-100k\|full")
        self.assertIn("-c max_wal_size=2GB", staged)
        self.assertIn("-c min_wal_size=256MB", staged)
        self.assertNotIn("max_wal_size=1GB", staged)
        self.assertIn("-c shared_buffers=2GB", staged)
        self.assertIn("-c effective_cache_size=6GB", staged)
        self.assertIn("-c wal_buffers=16MB", staged)

    def test_smoke_and_ci_wal_tune_unchanged(self) -> None:
        smoke = self._profile_tune_block("smoke")
        self.assertIn("-c shared_buffers=512MB", smoke)
        self.assertIn("-c max_wal_size=256MB", smoke)
        self.assertIn("-c min_wal_size=64MB", smoke)
        ci = self._profile_tune_block("ci")
        self.assertIn("-c shared_buffers=2GB", ci)
        self.assertIn("-c max_wal_size=768MB", ci)
        self.assertIn("-c min_wal_size=192MB", ci)
        self.assertNotIn("max_wal_size=2GB", ci)
        self.assertNotIn("max_wal_size=2GB", smoke)

    def test_durability_settings_explicit_and_never_disabled(self) -> None:
        for required in (
            "-c fsync=on",
            "-c full_page_writes=on",
            "-c synchronous_commit=on",
            "-c wal_compression=zstd",
            "-c autovacuum=off",
        ):
            self.assertIn(required, self.text)
        for forbidden in (
            "fsync=off",
            "full_page_writes=off",
            "synchronous_commit=off",
            "wal_compression=off",
            "wal_compression=on",
        ):
            self.assertNotIn(forbidden, self.text)
        # WAL tune and durability settings live in the PG_TUNE base block.
        base = re.search(r"PG_TUNE=\((.*?)\n\)", self.text, flags=re.DOTALL)
        self.assertIsNotNone(base)
        for required in ("-c fsync=on", "-c full_page_writes=on", "-c synchronous_commit=on",
                         "-c wal_compression=zstd"):
            self.assertIn(required, base.group(1))

    def test_path_validation_helper_wired_before_work_creation(self) -> None:
        self.assertIn('scripts/loadtest_storage.py" "${STORAGE_ARGS[@]}"', self.text)
        self.assertIn('--root "$LOCAL_ROOT" --root-override "$LOCAL_ROOT_OVERRIDE"', self.text)
        self.assertIn('--workdir "$WORKDIR_ARG"', self.text)
        self.assertIn('--evidence-dir "$EVIDENCE_ARG"', self.text)
        self.assertIn("storage-environment.json", self.text)
        helper_pos = self.text.index("loadtest_storage.py")
        for later in ("go build", "docker run"):
            self.assertLess(helper_pos, self.text.index(later))
        self.assertNotIn("--memory=3g", self.text)
        # 3.5 GiB RSS / 6 GiB staged budget comments (no stale 4 GiB mandates).
        self.assertIn("3.5 GiB RSS", self.text)
        self.assertIn("<=6GiB", self.text)
        # Mode-aware validation failure and stale comment/help wording fixes.
        self.assertIn('if [ "$STORAGE_MODE" = "local" ]; then', self.text)
        self.assertIn("local storage validation failed", self.text)
        self.assertIn("CI storage preparation failed", self.text)
        self.assertNotIn("tuned /data locally", self.text)
        self.assertIn("reference local storage", self.text)
        main_go = MAIN_GO.read_text(encoding="utf-8")
        self.assertNotIn("off the tuned volume", main_go)
        self.assertIn("off-reference local path", main_go)
        # Notes are read with a failing command substitution (no ignored process
        # substitution) and propagate helper failure.
        self.assertIn('NOTES_OUT="$(python3 "$ROOT/scripts/loadtest_storage.py" notes --metadata "$EVID/storage-environment.json")" || fail', self.text)
        self.assertIn('done <<<"$NOTES_OUT"', self.text)
        self.assertNotIn("done < <(", self.text)
        match = re.search(
            r'(NOTES_OUT=.*?done <<<"\$NOTES_OUT")',
            self.text,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(match, "notes-reading shell block not found")
        block = match.group(1)
        with tempfile.TemporaryDirectory() as tmp:
            fake_root = Path(tmp) / "root"
            (fake_root / "scripts").mkdir(parents=True)
            fake_helper = fake_root / "scripts/loadtest_storage.py"
            fake_helper.write_text("import sys\nsys.exit(3)\n", encoding="utf-8")
            script = (
                f"ROOT={str(fake_root)!r}; EVID=/tmp/fake-evid; NOTES=(); "
                'fail() { echo "loadtest: $*" >&2; exit 1; }; log() { :; }\n'
                + block
            )
            failed = subprocess.run(["bash", "-euo", "pipefail", "-c", script],
                                    capture_output=True, text=True, check=False)
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn("failed to read storage metadata notes", failed.stderr)
            fake_helper.write_text(
                "import sys\nprint('off-reference note one')\nprint('off-reference note two')\n",
                encoding="utf-8",
            )
            script_ok = script + "\nprintf 'NOTES=%s\\n' \"${NOTES[*]}\""
            succeeded = subprocess.run(["bash", "-euo", "pipefail", "-c", script_ok],
                                       capture_output=True, text=True, check=False)
            self.assertEqual(succeeded.returncode, 0, succeeded.stderr)
            self.assertIn("NOTES=off-reference note one off-reference note two", succeeded.stdout)

    def test_storage_and_script_tests_wired_into_agent_test_and_ci(self) -> None:
        agent = (ROOT / "scripts/agent-test.sh").read_text(encoding="utf-8")
        self.assertIn("python3 scripts/test_loadtest_storage.py", agent)
        self.assertIn("python3 scripts/test_loadtest_script.py", agent)
        workflow = (ROOT / ".github/workflows/policy-ci.yml").read_text(encoding="utf-8")
        self.assertIn("scripts/test_loadtest_storage.py", workflow)
        self.assertIn("scripts/test_loadtest_script.py", workflow)


if __name__ == "__main__":
    unittest.main()
