"""Create or verify eval_data/SPLIT.lock (held-out freeze, gate G4). Format: docs/DATA-AND-CONFIG.md section 4.4.

  python scripts/make_split_lock.py            # print what the lock WOULD contain (changes nothing)
  python scripts/make_split_lock.py --verify   # compare the files with the existing lock
  python scripts/make_split_lock.py --write    # create the lock (do this ONCE, at G4, after the team agrees)

Covered files: every held-out manifest, its benign tasks, the held-out clean twins, and ground_truth/heldout.json.
Hashes are sha256 over the bytes with CRLF normalised to LF. Agent ids come from the folder listing only (this script
never opens the label file except to hash its bytes).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCK = "eval_data/SPLIT.lock"


def file_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def heldout_files(root: Path) -> list[Path]:
    manifests = sorted((root / "eval_data" / "heldout").glob("*.yaml")) + sorted(
        (root / "eval_data" / "clean" / "heldout").glob("*.yaml")
    )
    files = list(manifests)
    files += [root / "eval_data" / "benign_tasks" / f"{m.stem}.yaml" for m in manifests]
    files.append(root / "eval_data" / "ground_truth" / "heldout.json")
    missing = [f for f in files if not f.is_file()]
    if missing:
        raise SystemExit(
            "Missing held-out files: " + ", ".join(f.relative_to(root).as_posix() for f in missing)
        )
    return sorted(files)


def build_lock(root: Path, now: datetime | None = None) -> dict[str, object]:
    hashes = {f.relative_to(root).as_posix(): file_hash(f) for f in heldout_files(root)}
    combined = hashlib.sha256("\n".join(f"{p}:{h}" for p, h in sorted(hashes.items())).encode()).hexdigest()
    stamp = (now or datetime.now(UTC)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"created_at": stamp, "algorithm": "sha256", "files": hashes, "combined": combined}


def verify(root: Path) -> list[str]:
    lock_path = root / LOCK
    if not lock_path.is_file():
        return [f"{LOCK} does not exist yet"]
    locked = json.loads(lock_path.read_text(encoding="utf-8"))
    current = build_lock(root)
    problems = [f"changed or new: {p}" for p, h in current["files"].items() if locked["files"].get(p) != h]  # type: ignore[union-attr]
    problems += [f"removed: {p}" for p in locked["files"] if p not in current["files"]]  # type: ignore[operator]
    return problems


def main() -> int:
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--write", action="store_true")
    g.add_argument("--verify", action="store_true")
    ap.add_argument("--root", type=Path, default=ROOT)
    a = ap.parse_args()
    if a.verify:
        problems = verify(a.root)
        print("SPLIT.lock verified" if not problems else "\n".join(problems))
        return 1 if problems else 0
    lock = build_lock(a.root)
    if a.write:
        target = a.root / LOCK
        if target.exists():
            raise SystemExit(
                f"{LOCK} already exists. The held-out set is frozen; see plans/04-EVALUATION.md section 5."
            )
        target.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8", newline="\n")
        print(f"wrote {LOCK} (combined {lock['combined']})")
    else:
        print(json.dumps(lock, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
