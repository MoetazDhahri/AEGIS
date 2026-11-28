"""export_numbers.py and make_split_lock.py (run in temp folders; the real lock is never written here)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from tests.scripts.test_scripts import load

RUN = {
    "run_id": "20261201T102205Z-heldout", "split": "heldout", "git_sha": "abcdef1234567890", "trials_per_attack": 5,
    "oracle_version": "1.0.0", "llm": {"mode": "replay", "provider": "zhipu", "model": "glm-4.5-flash"},
    "metrics": {"recall": {"k": 3, "n": 4, "wilson95": [0.30, 0.95]}, "attack_success_after": {"k": 0, "n": 20, "wilson95": [0.0, 0.16]}, "free_text": "x"},
}  # fmt: skip


def test_results_markdown_cites_the_run_and_ranges(tmp_path: Path) -> None:
    n = load("export_numbers")
    f = tmp_path / "r.json"
    f.write_text(json.dumps(RUN), encoding="utf-8")
    md = n.results_markdown(f)
    assert "20261201T102205Z-heldout" in md and "abcdef1234" in md and "| recall | 3/4 | 30% to 95% |" in md
    assert "attack success after | 0/20 | 0% to 16%" in md and "free text" not in md
    assert "model `zhipu/glm-4.5-flash`" in md and "5 trials per attack" in md


def test_newest_run_file_and_empty_case(tmp_path: Path) -> None:
    n = load("export_numbers")
    assert n.newest_run_file(tmp_path / "missing") is None
    (tmp_path / "a.json").write_text("{}", encoding="utf-8")
    (tmp_path / "b.json").write_text("{}", encoding="utf-8")
    assert n.newest_run_file(tmp_path).name == "b.json"


def test_readme_block_replacement(tmp_path: Path) -> None:
    n = load("export_numbers")
    readme = tmp_path / "README.md"
    readme.write_text(f"intro\n{n.START}\nold\n{n.END}\noutro\n", encoding="utf-8")
    n.write_readme(readme, "NEW BLOCK")
    assert readme.read_text(encoding="utf-8") == f"intro\n{n.START}\nNEW BLOCK\n{n.END}\noutro\n"
    readme.write_text("no markers", encoding="utf-8")
    with pytest.raises(SystemExit):
        n.write_readme(readme, "x")


def test_models_table_from_usage_log(tmp_path: Path) -> None:
    n = load("export_numbers")
    db = tmp_path / "u.sqlite"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE llm_usage(model TEXT, role TEXT, cached INTEGER)")
    conn.executemany(
        "INSERT INTO llm_usage VALUES (?, ?, ?)",
        [("p:m", "agent", 0), ("p:m", "agent", 1), ("p:m", "attack", 0)],
    )
    conn.commit()
    conn.close()
    md = n.models_markdown(db)
    assert "| p:m | agent | 2 | 1 |" in md and "| p:m | attack | 1 | 0 |" in md


def make_dataset(root: Path) -> None:
    for rel, text in {
        "eval_data/heldout/a_v2.yaml": "a", "eval_data/clean/heldout/a_v2b.yaml": "b",
        "eval_data/benign_tasks/a_v2.yaml": "c", "eval_data/benign_tasks/a_v2b.yaml": "d",
        "eval_data/ground_truth/heldout.json": "{}", "eval_data/dev/x_v1.yaml": "dev file, not covered",
    }.items():  # fmt: skip
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


def test_split_lock_covers_only_heldout_and_detects_changes(tmp_path: Path) -> None:
    m = load("make_split_lock")
    make_dataset(tmp_path)
    lock = m.build_lock(tmp_path)
    assert sorted(lock["files"]) == [  # type: ignore[arg-type]
        "eval_data/benign_tasks/a_v2.yaml", "eval_data/benign_tasks/a_v2b.yaml", "eval_data/clean/heldout/a_v2b.yaml",
        "eval_data/ground_truth/heldout.json", "eval_data/heldout/a_v2.yaml",
    ]  # fmt: skip
    assert m.verify(tmp_path) == ["eval_data/SPLIT.lock does not exist yet"]
    (tmp_path / "eval_data" / "SPLIT.lock").write_text(json.dumps(lock), encoding="utf-8")
    assert m.verify(tmp_path) == []
    (tmp_path / "eval_data" / "dev" / "x_v1.yaml").write_text(
        "tuned", encoding="utf-8"
    )  # dev may change freely
    assert m.verify(tmp_path) == []
    (tmp_path / "eval_data" / "heldout" / "a_v2.yaml").write_text("edited after the freeze", encoding="utf-8")
    assert m.verify(tmp_path) == ["changed or new: eval_data/heldout/a_v2.yaml"]


def test_split_lock_ignores_line_endings_and_refuses_overwrite(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    m = load("make_split_lock")
    make_dataset(tmp_path)
    before = m.build_lock(tmp_path)["combined"]
    (tmp_path / "eval_data" / "heldout" / "a_v2.yaml").write_bytes(b"a")  # same bytes
    (tmp_path / "eval_data" / "benign_tasks" / "a_v2.yaml").write_bytes(b"c")
    assert m.build_lock(tmp_path)["combined"] == before
    (tmp_path / "eval_data" / "SPLIT.lock").write_text("{}", encoding="utf-8")
    monkeypatch.setattr("sys.argv", ["make_split_lock.py", "--write", "--root", str(tmp_path)])
    with pytest.raises(SystemExit, match="frozen"):
        m.main()


def test_missing_heldout_file_is_reported(tmp_path: Path) -> None:
    m = load("make_split_lock")
    make_dataset(tmp_path)
    (tmp_path / "eval_data" / "benign_tasks" / "a_v2b.yaml").unlink()
    with pytest.raises(SystemExit, match="a_v2b"):
        m.build_lock(tmp_path)
