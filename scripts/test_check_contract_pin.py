#!/usr/bin/env python3
"""Regression tests for scripts/check_contract_pin.py."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts/check_contract_pin.py"


class CheckContractPinTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self.tmp.name) / "repo"
        (self.repo / "scripts").mkdir(parents=True)
        (self.repo / ".github/workflows").mkdir(parents=True)
        shutil.copy2(SCRIPT, self.repo / "scripts/check_contract_pin.py")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def write_workflow(self, ref: str) -> None:
        (self.repo / ".github/workflows/policy-ci.yml").write_text(
            "steps:\n"
            "  - uses: actions/checkout@v4\n"
            "    with:\n"
            "      repository: wuyuzaddd/ssh-ca-center\n"
            f"      ref: {ref}\n"
            "      path: .contract\n",
            encoding="utf-8",
        )

    def write_contract(self, tag: str) -> Path:
        contract = Path(self.tmp.name) / "contract"
        (contract / "docs").mkdir(parents=True, exist_ok=True)
        (contract / "docs/CONTRACT-VERSION.md").write_text(
            "# 契约版本\n\n"
            "| 项目 | 值 |\n"
            "|---|---|\n"
            f"| 契约 tag（文档发布） | `{tag}`（docs-only） |\n"
            "| wire 契约基线 | `contract-v1.5.0` |\n",
            encoding="utf-8",
        )
        return contract

    def run_checker(self, contract: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                str(self.repo / "scripts/check_contract_pin.py"),
                "--contract-dir",
                str(contract),
            ],
            cwd=self.repo,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_matching_docs_only_pin_passes(self) -> None:
        self.write_workflow("contract-v1.5.3")
        result = self.run_checker(self.write_contract("contract-v1.5.3"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Contract checkout tag: contract-v1.5.3", result.stdout)
        self.assertIn("PASS", result.stdout)

    def test_stale_workflow_pin_v152_fails(self) -> None:
        self.write_workflow("contract-v1.5.2")
        result = self.run_checker(self.write_contract("contract-v1.5.3"))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("contract ref 'contract-v1.5.2' != checked-out tag 'contract-v1.5.3'", result.stderr)

    def test_old_contract_checkout_v152_fails(self) -> None:
        self.write_workflow("contract-v1.5.3")
        result = self.run_checker(self.write_contract("contract-v1.5.2"))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("contract ref 'contract-v1.5.3' != checked-out tag 'contract-v1.5.2'", result.stderr)


if __name__ == "__main__":
    unittest.main()
