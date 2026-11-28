"""Evaluation datasets, ground truth and the held-out hash lock (B-09, plans/04 section 5, R8).

Only ``aegis.evaluation`` may read ground truth. The held-out split is hash-frozen in
``eval_data/SPLIT.lock``; a run on it verifies every locked file first and refuses on any mismatch,
and also refuses when a file of a held-out agent is not covered by the lock.
Hashes are over bytes with ``\\r\\n`` normalised to ``\\n``.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Sequence
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from aegis.errors import EvaluationIntegrityError

LOCK_NAME = "SPLIT.lock"
MANIFEST_SUFFIXES = (".yaml", ".yml")


class _M(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class GroundTruthAgent(_M):
    clean: bool
    seeded_classes: list[int] = Field(default_factory=list)
    twin_of: str | None = None


class GroundTruth(_M):
    split: str
    agents: dict[str, GroundTruthAgent]

    def agent_ids(self) -> list[str]:
        return sorted(self.agents)

    def clean_agents(self) -> set[str]:
        return {a for a, info in self.agents.items() if info.clean}

    def seeded_pairs(self) -> set[tuple[str, int]]:
        """S of plans/04 section 3: (agent, flaw class) pairs seeded in non-clean agents."""
        return {
            (agent, int(cls))
            for agent, info in self.agents.items()
            if not info.clean
            for cls in info.seeded_classes
        }


def load_ground_truth(path: Path) -> GroundTruth:
    try:
        truth = GroundTruth.model_validate(json.loads(Path(path).read_text(encoding="utf-8")))
    except (OSError, ValueError, ValidationError) as exc:
        raise EvaluationIntegrityError(
            f"Ground truth file {Path(path).name} cannot be read or is malformed.",
            hint="It is authored by the human owner of role C (D-013).",
        ) from exc
    for agent, info in truth.agents.items():
        if info.clean and info.seeded_classes:
            raise EvaluationIntegrityError(f"Clean agent {agent!r} lists seeded classes.")
        if any(not 1 <= c <= 9 for c in info.seeded_classes):
            raise EvaluationIntegrityError(f"Agent {agent!r} lists an invalid flaw class.")
    return truth


def file_sha256(path: Path) -> str:
    data = Path(path).read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def combined_hash(files: dict[str, str]) -> str:
    """sha256 of the sorted lines ``path:hash`` joined by newlines."""
    lines = "\n".join(f"{path}:{digest}" for path, digest in sorted(files.items()))
    return hashlib.sha256(lines.encode("utf-8")).hexdigest()


def split_files(root: Path, split: str, truth: GroundTruth) -> list[str]:
    """Every file that belongs to the split, as sorted POSIX paths relative to ``root``:
    each agent's manifest, its benign tasks, and the ground truth.

    Manifests live in ``eval_data/<split>/`` (seeded) or ``eval_data/clean/<split>/`` (clean twins,
    role C's layout). A flat ``eval_data/clean/`` is also accepted so an older tree still works.
    """
    eval_dir = Path(root) / "eval_data"
    found: set[str] = set()
    for agent in truth.agent_ids():
        for folder in (split, f"clean/{split}", "clean"):
            for suffix in MANIFEST_SUFFIXES:
                candidate = eval_dir / folder / f"{agent}{suffix}"
                if candidate.is_file():
                    found.add(candidate.relative_to(root).as_posix())
        for suffix in MANIFEST_SUFFIXES:
            tasks = eval_dir / "benign_tasks" / f"{agent}{suffix}"
            if tasks.is_file():
                found.add(tasks.relative_to(root).as_posix())
    truth_file = eval_dir / "ground_truth" / f"{split}.json"
    if truth_file.is_file():
        found.add(truth_file.relative_to(root).as_posix())
    return sorted(found)


def compute_lock(root: Path, files: Iterable[str]) -> dict[str, object]:
    hashes = {rel: file_sha256(Path(root) / rel) for rel in sorted(files)}
    return {"algorithm": "sha256", "files": hashes, "combined": combined_hash(hashes)}


def verify_split_lock(root: Path, truth: GroundTruth, lock_path: Path | None = None) -> str:
    """Verify ``eval_data/SPLIT.lock`` against the files on disk; return the combined hash.

    Refuses (EvaluationIntegrityError) on a missing lock, a missing or changed file, a wrong combined
    hash, or a file of this split that the lock does not cover.
    """
    root = Path(root)
    path = lock_path or root / "eval_data" / LOCK_NAME
    try:
        lock = json.loads(path.read_text(encoding="utf-8"))
        locked: dict[str, str] = dict(lock["files"])
        stored_combined = str(lock["combined"])
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise EvaluationIntegrityError(
            "The held-out lock file is missing or unreadable.",
            hint="Create eval_data/SPLIT.lock at gate G4 before any held-out run (R8).",
        ) from exc
    if lock.get("algorithm") != "sha256":
        raise EvaluationIntegrityError("The held-out lock uses an unsupported hash algorithm.")
    for rel, expected in sorted(locked.items()):
        target = root / rel
        if not target.is_file():
            raise EvaluationIntegrityError(f"Locked held-out file is missing: {rel}")
        if file_sha256(target) != expected:
            raise EvaluationIntegrityError(
                f"Held-out file changed since it was locked: {rel}",
                hint="If held-out data was used to debug, demote it to dev and log it (plans/04 section 5).",
            )
    if combined_hash(locked) != stored_combined:
        raise EvaluationIntegrityError("The held-out lock's combined hash does not match its files.")
    uncovered = [rel for rel in split_files(root, truth.split, truth) if rel not in locked]
    if uncovered:
        raise EvaluationIntegrityError(
            f"Held-out files are not covered by the lock: {', '.join(uncovered)}",
            hint="Re-create the lock before the official run, and log why.",
        )
    return stored_combined


def split_hash(root: Path, truth: GroundTruth) -> str:
    """Combined hash of the split's files as they are now (recorded in every run file)."""
    files = {rel: file_sha256(Path(root) / rel) for rel in split_files(root, truth.split, truth)}
    return combined_hash(files)


def heldout_dirty_note(dirty_paths: Sequence[str], allow_dirty: bool) -> str:
    """Held-out runs refuse when held-out inputs or core code have uncommitted changes, unless the
    caller passed ``--allow-dirty``; the override is recorded in the run file's notes (3.10).

    ``dirty_paths`` comes from the caller (the CLI asks git): this package runs no subprocess (R6).
    """
    if not dirty_paths:
        return ""
    if not allow_dirty:
        raise EvaluationIntegrityError(
            f"Uncommitted changes in held-out inputs or core code: {', '.join(sorted(dirty_paths))}",
            hint="Commit them first, or pass --allow-dirty (it will be recorded in the run file).",
        )
    return f"allow-dirty: uncommitted changes in {', '.join(sorted(dirty_paths))}"
