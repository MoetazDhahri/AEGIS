"""Enforce CLAUDE.md section 2 (R10): a role may only change paths it owns.

Usage:
  python scripts/check_ownership.py --staged                      # pre-commit; role from env AEGIS_ROLE
  python scripts/check_ownership.py --range origin/main...HEAD --role-from-branch a/topic   # CI
Flags: --role A|B|C, --allow-governance, --allow-contract (or env AEGIS_GOVERNANCE_EDIT=1 / AEGIS_CONTRACT_CHANGE=1).
Branch prefixes: a/ b/ c/ = that role; gov/ = governance edits; contract/ = governance + contract edits.
Exit code 0 ok, 1 violation, 2 usage error.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import PurePosixPath

OWNERS: dict[str, tuple[str, ...]] = {
    "A": (
        "src/aegis/analyzer/",
        "src/aegis/explain/",
        "src/aegis/fixgen/",
        "src/aegis/enforcement/",
        "tests/analyzer/",
        "tests/enforcement/",
        "tests/fixgen/",
    ),
    "B": (
        "src/aegis/prover/",
        "src/aegis/llm/",
        "src/aegis/evaluation/",
        "tests/prover/",
        "tests/evaluation/",
        "evidence/",
    ),
    "C": (
        "src/aegis/agents/",
        "src/aegis/cli/",
        "src/aegis/report/",
        "src/aegis/store/",
        "src/aegis/errors.py",
        "src/aegis/ids.py",
        "src/aegis/config.py",
        "src/aegis/logsetup.py",
        "extension/",
        "admin/",
        "landing/",
        "packaging/",
        "eval_data/",
        "data/",
        "README.md",
        "CODE_SIGNING_POLICY.md",
        "submission/",
        "scripts/",
        "tests/agents/",
        "tests/cli/",
        "tests/report/",
        "tests/store/",
        "tests/scripts/",
        "pyproject.toml",
        "constraints.txt",
        ".gitignore",
        ".gitattributes",
        ".env.example",
        ".dockerignore",
        "Dockerfile",
        "Dockerfile.admin",
        "docker-compose.yml",
        "render.yaml",
        ".github/",
        ".claude/",
    ),
}
SHARED_APPEND = ("docs/DECISIONS.md", "plans/STATUS.md", "docs/CONTRACT_CHANGES.md")
FROZEN = ("src/aegis/contracts.py", "src/aegis/ports.py", "docs/CONTRACTS.md")
GOVERNANCE_EXACT = (
    "AGENTS.md",
    "CLAUDE.md",
    "src/aegis/__init__.py",
    "tests/__init__.py",
    "tests/test_architecture.py",
    "tests/test_contracts.py",
)
GOVERNANCE_PREFIX = ("docs/", "plans/")


def classify(path: str) -> str:
    """Return 'A'|'B'|'C'|'shared'|'frozen'|'governance'|'unowned'."""
    p = PurePosixPath(path).as_posix()
    if p in FROZEN:
        return "frozen"
    if p in SHARED_APPEND:
        return "shared"
    if PurePosixPath(p).name in {"CLAUDE.md", "AGENTS.md"}:
        return "governance"
    for role, prefixes in OWNERS.items():
        if any(p == x or (x.endswith("/") and p.startswith(x)) for x in prefixes):
            return role
    if p in GOVERNANCE_EXACT or p.startswith(GOVERNANCE_PREFIX):
        return "governance"
    return "unowned"


def violations(role: str, paths: list[str], *, governance: bool, contract: bool) -> list[str]:
    bad: list[str] = []
    for path in paths:
        owner = classify(path)
        if owner == role or owner == "shared":
            continue
        if owner == "frozen" and contract:
            continue
        if owner == "governance" and (governance or contract):
            continue
        reason = {
            "frozen": "frozen contract file (needs the contract-change protocol, CLAUDE.md section 5)",
            "governance": "governance file (needs a gov/ branch or AEGIS_GOVERNANCE_EDIT=1)",
            "unowned": "path is not owned by any role (ask the user; log in docs/DECISIONS.md)",
        }.get(owner, f"owned by role {owner}")
        bad.append(f"{path}: {reason}")
    return bad


def role_from_branch(branch: str) -> tuple[str, bool, bool]:
    prefix = branch.split("/", 1)[0]
    if prefix in {"a", "b", "c"}:
        return prefix.upper(), False, False
    if prefix == "gov":
        return "GOV", True, False
    if prefix == "contract":
        return "GOV", True, True
    raise SystemExit(
        f"Branch '{branch}' must start with a/, b/, c/, gov/ or contract/ (CLAUDE.md section 11)."
    )


def _changed(args: argparse.Namespace) -> list[str]:
    cmd = ["git", "diff", "--name-only", "--diff-filter=ACMRD"]
    cmd += ["--cached"] if args.staged else [args.range]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout  # noqa: S603
    return [line for line in out.splitlines() if line]


def main() -> int:
    ap = argparse.ArgumentParser()
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--staged", action="store_true")
    mode.add_argument("--range")
    ap.add_argument("--role", choices=["A", "B", "C"])
    ap.add_argument("--role-from-branch")
    ap.add_argument("--allow-governance", action="store_true")
    ap.add_argument("--allow-contract", action="store_true")
    args = ap.parse_args()

    governance = args.allow_governance or os.environ.get("AEGIS_GOVERNANCE_EDIT") == "1"
    contract = args.allow_contract or os.environ.get("AEGIS_CONTRACT_CHANGE") == "1"
    if args.role_from_branch:
        role, g, c = role_from_branch(args.role_from_branch)
        governance, contract = governance or g, contract or c
    else:
        role = args.role or os.environ.get("AEGIS_ROLE", "")
        if role not in {"A", "B", "C"}:
            print(
                "AEGIS_ROLE is not set to A, B or C (or pass --role). Ask the user which role you are.",
                file=sys.stderr,
            )
            return 2
    changed = _changed(args)
    bad = violations(role, changed, governance=governance, contract=contract)
    if bad:
        print(f"Ownership violations for role {role}:", file=sys.stderr)
        for line in bad:
            print(f"  - {line}", file=sys.stderr)
        return 1
    print(f"Ownership OK for role {role} ({len(changed)} changed file(s)).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
