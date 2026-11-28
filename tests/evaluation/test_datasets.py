"""B-09: ground truth loading and the held-out hash lock (R8)."""

import json
from pathlib import Path

import pytest

from aegis.errors import EvaluationIntegrityError
from aegis.evaluation import datasets as ds


def _tree(root: Path, split: str = "heldout") -> ds.GroundTruth:
    """A small eval_data tree: two seeded agents, a clean twin kept in clean/, benign tasks, ground truth."""
    eval_dir = root / "eval_data"
    for rel, text in {
        f"{split}/alpha_v1.yaml": "agent: alpha\n",
        f"{split}/beta_v1.yaml": "agent: beta\n",
        "clean/alpha_v1_clean.yaml": "agent: alpha clean\n",
        "benign_tasks/alpha_v1.yaml": "- task_id: a\n",
        "benign_tasks/beta_v1.yaml": "- task_id: b\n",
        "benign_tasks/alpha_v1_clean.yaml": "- task_id: c\n",
    }.items():
        path = eval_dir / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    truth = {
        "split": split,
        "agents": {
            "alpha_v1": {"clean": False, "seeded_classes": [1, 2]},
            "beta_v1": {"clean": False, "seeded_classes": [5]},
            "alpha_v1_clean": {"clean": True, "seeded_classes": [], "twin_of": "alpha_v1"},
        },
    }
    (eval_dir / "ground_truth").mkdir(parents=True, exist_ok=True)
    (eval_dir / "ground_truth" / f"{split}.json").write_text(json.dumps(truth), encoding="utf-8")
    return ds.load_ground_truth(eval_dir / "ground_truth" / f"{split}.json")


def _lock(root: Path, truth: ds.GroundTruth) -> Path:
    lock = ds.compute_lock(root, ds.split_files(root, truth.split, truth))
    path = root / "eval_data" / ds.LOCK_NAME
    path.write_text(json.dumps({"created_at": "2026-12-01T09:00:00Z", **lock}), encoding="utf-8")
    return path


# ---- ground truth ------------------------------------------------------------------------------
def test_ground_truth_views(tmp_path: Path) -> None:
    truth = _tree(tmp_path)
    assert truth.agent_ids() == ["alpha_v1", "alpha_v1_clean", "beta_v1"]
    assert truth.clean_agents() == {"alpha_v1_clean"}
    assert truth.seeded_pairs() == {("alpha_v1", 1), ("alpha_v1", 2), ("beta_v1", 5)}


@pytest.mark.parametrize(
    "bad",
    [
        "not json",
        "[]",
        json.dumps({"split": "dev", "agents": {"a_agent": {"clean": True, "seeded_classes": [1]}}}),
        json.dumps({"split": "dev", "agents": {"a_agent": {"clean": False, "seeded_classes": [10]}}}),
        json.dumps(
            {"split": "dev", "agents": {"a_agent": {"clean": False, "seeded_classes": [], "oops": 1}}}
        ),
        json.dumps({"agents": {}}),
    ],
)
def test_bad_ground_truth_is_refused(tmp_path: Path, bad: str) -> None:
    path = tmp_path / "dev.json"
    path.write_text(bad, encoding="utf-8")
    with pytest.raises(EvaluationIntegrityError):
        ds.load_ground_truth(path)
    with pytest.raises(EvaluationIntegrityError):
        ds.load_ground_truth(tmp_path / "missing.json")


# ---- hashing -----------------------------------------------------------------------------------
def test_hash_ignores_windows_line_endings(tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_bytes(b"one\r\ntwo\r\n")
    (tmp_path / "b.txt").write_bytes(b"one\ntwo\n")
    (tmp_path / "c.txt").write_bytes(b"one\ntwo")
    assert ds.file_sha256(tmp_path / "a.txt") == ds.file_sha256(tmp_path / "b.txt")
    assert ds.file_sha256(tmp_path / "a.txt") != ds.file_sha256(tmp_path / "c.txt")


def test_combined_hash_depends_on_paths_and_contents_not_order() -> None:
    one = {"x/a": "1" * 64, "x/b": "2" * 64}
    assert ds.combined_hash(one) == ds.combined_hash(dict(reversed(one.items())))
    assert ds.combined_hash(one) != ds.combined_hash({"x/a": "1" * 64, "x/c": "2" * 64})
    assert ds.combined_hash(one) != ds.combined_hash({"x/a": "1" * 64, "x/b": "3" * 64})


def test_split_files_cover_manifests_twins_tasks_and_ground_truth(tmp_path: Path) -> None:
    truth = _tree(tmp_path)
    assert ds.split_files(tmp_path, "heldout", truth) == [
        "eval_data/benign_tasks/alpha_v1.yaml",
        "eval_data/benign_tasks/alpha_v1_clean.yaml",
        "eval_data/benign_tasks/beta_v1.yaml",
        "eval_data/clean/alpha_v1_clean.yaml",
        "eval_data/ground_truth/heldout.json",
        "eval_data/heldout/alpha_v1.yaml",
        "eval_data/heldout/beta_v1.yaml",
    ]


def test_split_hash_changes_when_any_file_changes(tmp_path: Path) -> None:
    truth = _tree(tmp_path)
    before = ds.split_hash(tmp_path, truth)
    assert before == ds.split_hash(tmp_path, truth)
    (tmp_path / "eval_data" / "heldout" / "beta_v1.yaml").write_text(
        "agent: beta changed\n", encoding="utf-8"
    )
    assert ds.split_hash(tmp_path, truth) != before


# ---- the lock ----------------------------------------------------------------------------------
def test_a_correct_lock_verifies(tmp_path: Path) -> None:
    truth = _tree(tmp_path)
    _lock(tmp_path, truth)
    assert ds.verify_split_lock(tmp_path, truth) == ds.split_hash(tmp_path, truth)


def test_a_changed_file_is_refused(tmp_path: Path) -> None:
    truth = _tree(tmp_path)
    _lock(tmp_path, truth)
    (tmp_path / "eval_data" / "benign_tasks" / "beta_v1.yaml").write_text(
        "- task_id: tuned\n", encoding="utf-8"
    )
    with pytest.raises(EvaluationIntegrityError, match="changed since it was locked"):
        ds.verify_split_lock(tmp_path, truth)


def test_a_deleted_file_is_refused(tmp_path: Path) -> None:
    truth = _tree(tmp_path)
    _lock(tmp_path, truth)
    (tmp_path / "eval_data" / "heldout" / "beta_v1.yaml").unlink()
    with pytest.raises(EvaluationIntegrityError, match="missing"):
        ds.verify_split_lock(tmp_path, truth)


def test_a_file_the_lock_does_not_cover_is_refused(tmp_path: Path) -> None:
    truth = _tree(tmp_path)
    _lock(tmp_path, truth)
    extra = tmp_path / "eval_data" / "benign_tasks" / "alpha_v1.yml"
    extra.write_text("- task_id: sneaked_in\n", encoding="utf-8")
    with pytest.raises(EvaluationIntegrityError, match="not covered"):
        ds.verify_split_lock(tmp_path, truth)


def test_missing_or_tampered_lock_is_refused(tmp_path: Path) -> None:
    truth = _tree(tmp_path)
    with pytest.raises(EvaluationIntegrityError, match="missing or unreadable"):
        ds.verify_split_lock(tmp_path, truth)
    path = _lock(tmp_path, truth)
    data = json.loads(path.read_text(encoding="utf-8"))
    data["combined"] = "0" * 64
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(EvaluationIntegrityError, match="combined hash"):
        ds.verify_split_lock(tmp_path, truth)
    data["combined"], data["algorithm"] = ds.combined_hash(data["files"]), "md5"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(EvaluationIntegrityError, match="algorithm"):
        ds.verify_split_lock(tmp_path, truth)
    path.write_text("not json", encoding="utf-8")
    with pytest.raises(EvaluationIntegrityError):
        ds.verify_split_lock(tmp_path, truth)


def test_dirty_inputs_refuse_unless_explicitly_allowed() -> None:
    assert ds.heldout_dirty_note([], False) == ""
    with pytest.raises(EvaluationIntegrityError):
        ds.heldout_dirty_note(["src/aegis/prover/oracle/canary_check.py"], False)
    note = ds.heldout_dirty_note(["b.py", "a.py"], True)
    assert note == "allow-dirty: uncommitted changes in a.py, b.py"
