#!/usr/bin/env python3
"""Verify the CA CI contract checkout pin matches the checked-out contract tag."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TAG_RE = re.compile(r"\|\s*契约 tag(?:（文档发布）)?\s*\|\s*`?(contract-v[0-9]+\.[0-9]+\.[0-9]+)`?[^|\n]*\|")
REF_RE = re.compile(
    r"repository:\s*wuyuzaddd/ssh-ca-center\b[\s\S]{0,220}?\bref:\s*([A-Za-z0-9._:-]+)"
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--contract-dir", type=Path, default=ROOT.parent / "sshCA-center")
    args = parser.parse_args()

    failures: list[str] = []
    workflows = ROOT / ".github/workflows"
    refs: list[tuple[str, str]] = []
    for path in sorted(workflows.glob("*.yml")) + sorted(workflows.glob("*.yaml")):
        for ref in REF_RE.findall(path.read_text(encoding="utf-8")):
            refs.append((path.name, ref))
    if not refs:
        failures.append("no workflow checkout of wuyuzaddd/ssh-ca-center found")
    for name, ref in refs:
        if not ref.startswith("contract-v"):
            failures.append(f"{name}: contract ref {ref!r} is not a contract-vX.Y.Z tag")
    if refs and len({ref for _, ref in refs}) != 1:
        failures.append(f"inconsistent workflow contract refs: {refs}")

    version_file = args.contract_dir / "docs/CONTRACT-VERSION.md"
    if not version_file.is_file():
        failures.append(f"contract checkout missing at {args.contract_dir} (no docs/CONTRACT-VERSION.md)")
    else:
        match = TAG_RE.search(version_file.read_text(encoding="utf-8"))
        if not match:
            failures.append("cannot read 契约 tag from contract docs/CONTRACT-VERSION.md")
        else:
            tag = match.group(1)
            if refs:
                for name, ref in refs:
                    if ref != tag:
                        failures.append(f"{name}: contract ref {ref!r} != checked-out tag {tag!r}")
            print(f"Contract checkout tag: {tag}")

    if failures:
        print("FAILED", file=sys.stderr)
        for failure in failures:
            print(f"  {failure}", file=sys.stderr)
        return 1
    print("PASS  CA contract pin matches checked-out contract tag")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
