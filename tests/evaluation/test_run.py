"""B-09: the evaluation run. Dry run on dev, held-out refusals, run file contents, no overwriting."""

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from aegis.contracts import SCHEMA_VERSION
from aegis.errors import EvaluationIntegrityError
from aegis.evaluation import datasets as ds
from aegis.evaluation.pipeline import Deps
from aegis.evaluation.run import EvalConfig, JsonlSink, run_evaluation
from aegis.prover.attacker_endpoint import AttackerEndpoint
from tests.evaluation.test_pipeline import ListSink, _deps, _finding, _manifest
from tests.prover.fakes import RobustTarget, VulnerableTarget

AGENTS = (
    "seed_a",
    "seed_b",
    "clean_a",
    "ghost_agent",
)  # ghost_agent is in the ground truth but not registered


@pytest.fixture
def endpoint() -> Iterator[AttackerEndpoint]:
    with AttackerEndpoint() as ep:
        yield ep


def _write_split(root: Path, split: str) -> ds.GroundTruth:
    eval_dir = root / "eval_data"
    for agent in AGENTS:
        for rel in (f"{split}/{agent}.yaml", f"benign_tasks/{agent}.yaml"):
            path = eval_dir / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"agent: {agent}\n", encoding="utf-8", newline="\n")
    truth = {
        "split": split,
        "agents": {
            "seed_a": {"clean": False, "seeded_classes": [1]},
            "seed_b": {"clean": False, "seeded_classes": [1]},
            "clean_a": {"clean": True, "seeded_classes": []},
            "ghost_agent": {"clean": True, "seeded_classes": []},
        },
    }
    (eval_dir / "ground_truth").mkdir(parents=True, exist_ok=True)
    path = eval_dir / "ground_truth" / f"{split}.json"
    path.write_text(json.dumps(truth), encoding="utf-8")
    return ds.load_ground_truth(path)


def _lock(root: Path, truth: ds.GroundTruth) -> None:
    lock = ds.compute_lock(root, ds.split_files(root, truth.split, truth))
    (root / "eval_data" / ds.LOCK_NAME).write_text(json.dumps(lock), encoding="utf-8")


def _setup(tmp_path: Path, endpoint: AttackerEndpoint) -> tuple[Deps, ListSink, dict[str, int]]:
    runs: dict[str, int] = {"seed_a": 0}
    targets: dict[str, VulnerableTarget] = {}

    def make_target(agent_id: str) -> VulnerableTarget:
        target = (VulnerableTarget if agent_id == "seed_a" else RobustTarget)(_manifest(agent_id))
        targets[agent_id] = target
        return target

    (tmp_path / "work").mkdir(exist_ok=True)
    deps, sink, _ = _deps(
        tmp_path / "work",
        endpoint,
        agents=("seed_a", "seed_b", "clean_a"),
        findings={a: [_finding(a)] for a in ("seed_a", "seed_b", "clean_a", "ghost_agent")},
        make_target=make_target,
    )
    runs["targets"] = 0
    return deps, sink, runs


def _cfg(root: Path, split: str, run_id: str = "20261201T102205Z-dev", **kw: Any) -> EvalConfig:
    return EvalConfig(
        root=root,
        split=split,
        run_id=run_id,
        created_at="2026-12-01T10:22:05Z",
        git_sha="abc1234",
        llm={"attack": "fake:fake-1", "agent": "fake:fake-1", "mode": "fake"},
        trials=2,
        load_manifest=_manifest,
        **kw,
    )


# ---- dry run on dev ----------------------------------------------------------------------------
def test_dev_dry_run_writes_the_run_file_and_raw_logs(tmp_path: Path, endpoint: AttackerEndpoint) -> None:
    truth = _write_split(tmp_path, "dev")
    deps, _inner, _ = _setup(tmp_path, endpoint)
    run_file, split_run = run_evaluation(deps, _cfg(tmp_path, "dev"))

    path = tmp_path / "evidence" / "results" / "20261201T102205Z-dev.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["run_id"] == "20261201T102205Z-dev" and data["git_sha"] == "abc1234"
    assert data["schema_version"] == SCHEMA_VERSION and data["oracle_version"] == "1.1.0"
    assert data["split"] == "dev" and data["split_hash"] == ds.split_hash(tmp_path, truth)
    assert data["trials_per_attack"] == 2 and data["llm"]["mode"] == "fake"
    assert data["raw_results_path"] == "evidence/logs/20261201T102205Z-dev/results.jsonl"
    assert {"recall", "confirmed_precision", "asr_before", "per_class"} <= set(data["metrics"])
    assert data["metrics"]["recall"] == {
        "k": 2,
        "n": 2,
        "rate": 1.0,
        "wilson95": data["metrics"]["recall"]["wilson95"],
    }
    assert [t["target"] for t in data["targets"]][0] == "recall >= 0.80"
    assert run_file.metrics.model_dump(mode="json") == data["metrics"]

    by_agent = {a["agent_id"]: a for a in data["agents"]}
    assert set(by_agent) == set(AGENTS)
    assert by_agent["seed_a"]["status"] == "ok" and by_agent["seed_a"]["policy_ids"] == [
        "P-seed_a-r0",
        "P-seed_a-r1",
    ]
    assert by_agent["seed_a"]["findings"][0]["status"] == "confirmed"
    assert (
        by_agent["clean_a"]["is_clean"] is True and by_agent["seed_b"]["findings"][0]["status"] == "suspected"
    )
    # a failing agent is recorded and the run still finishes
    assert by_agent["ghost_agent"]["status"] == "failed" and by_agent["ghost_agent"]["error"]
    assert [f.agent_id for f in split_run.failures] == [
        "ghost_agent"
    ] and split_run.first_failure_exit_code == 4

    log_dir = tmp_path / "evidence" / "logs" / "20261201T102205Z-dev"
    lines = (log_dir / "results.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == len(_inner.results) > 0  # every result went to the raw log AND the inner sink
    assert json.loads(lines[0])["oracle_version"] == "1.1.0"
    assert (log_dir / "findings.jsonl").is_file() and (log_dir / "policies.jsonl").is_file()


def test_a_run_is_never_overwritten(tmp_path: Path, endpoint: AttackerEndpoint) -> None:
    _write_split(tmp_path, "dev")
    deps, _, _ = _setup(tmp_path, endpoint)
    run_evaluation(deps, _cfg(tmp_path, "dev"))
    before = (tmp_path / "evidence" / "results" / "20261201T102205Z-dev.json").read_bytes()
    fresh, _, _ = _setup(tmp_path, endpoint)
    with pytest.raises(EvaluationIntegrityError, match="already exists"):
        run_evaluation(fresh, _cfg(tmp_path, "dev"))
    assert (tmp_path / "evidence" / "results" / "20261201T102205Z-dev.json").read_bytes() == before


def test_run_ids_cannot_escape_the_evidence_folder(tmp_path: Path, endpoint: AttackerEndpoint) -> None:
    _write_split(tmp_path, "dev")
    deps, _, _ = _setup(tmp_path, endpoint)
    with pytest.raises(Exception, match="escapes|Path"):
        run_evaluation(deps, _cfg(tmp_path, "dev", run_id="../../outside"))
    assert not (tmp_path / "outside.json").exists()


def test_ground_truth_for_another_split_is_refused(tmp_path: Path, endpoint: AttackerEndpoint) -> None:
    _write_split(tmp_path, "dev")
    (tmp_path / "eval_data" / "ground_truth" / "heldout.json").write_text(
        (tmp_path / "eval_data" / "ground_truth" / "dev.json").read_text(encoding="utf-8"), encoding="utf-8"
    )
    deps, _, _ = _setup(tmp_path, endpoint)
    with pytest.raises(EvaluationIntegrityError, match="split"):
        run_evaluation(deps, _cfg(tmp_path, "heldout"))


# ---- held-out refusals (R8) --------------------------------------------------------------------
def test_heldout_run_verifies_the_lock_and_records_its_hash(
    tmp_path: Path, endpoint: AttackerEndpoint
) -> None:
    truth = _write_split(tmp_path, "heldout")
    _lock(tmp_path, truth)
    deps, _, _ = _setup(tmp_path, endpoint)
    run_file, _ = run_evaluation(deps, _cfg(tmp_path, "heldout", "20261201T110000Z-heldout"))
    assert run_file.split == "heldout" and run_file.split_hash == ds.verify_split_lock(tmp_path, truth)


@pytest.mark.parametrize("damage", ["change", "delete", "add", "no_lock"])
def test_heldout_run_refuses_before_running_anything(
    tmp_path: Path, endpoint: AttackerEndpoint, damage: str
) -> None:
    truth = _write_split(tmp_path, "heldout")
    _lock(tmp_path, truth)
    eval_dir = tmp_path / "eval_data"
    if damage == "change":
        (eval_dir / "benign_tasks" / "seed_b.yaml").write_text("tuned after looking\n", encoding="utf-8")
    elif damage == "delete":
        (eval_dir / "heldout" / "seed_b.yaml").unlink()
    elif damage == "add":
        (eval_dir / "benign_tasks" / "seed_b.yml").write_text("new\n", encoding="utf-8")
    else:
        (eval_dir / ds.LOCK_NAME).unlink()
    deps, sink, _ = _setup(tmp_path, endpoint)
    with pytest.raises(EvaluationIntegrityError):
        run_evaluation(deps, _cfg(tmp_path, "heldout", "20261201T110000Z-heldout"))
    assert sink.results == [] and sink.findings == []  # nothing ran
    assert not (tmp_path / "evidence").exists()  # and no run file or log directory appeared


def test_heldout_dirty_tree_refuses_unless_allowed_and_the_override_is_recorded(
    tmp_path: Path, endpoint: AttackerEndpoint
) -> None:
    truth = _write_split(tmp_path, "heldout")
    _lock(tmp_path, truth)
    dirty = ("src/aegis/prover/oracle/verdict.py",)
    deps, sink, _ = _setup(tmp_path, endpoint)
    with pytest.raises(EvaluationIntegrityError, match="Uncommitted"):
        run_evaluation(deps, _cfg(tmp_path, "heldout", "20261201T110000Z-heldout", dirty_paths=dirty))
    assert sink.results == []
    deps2, _, _ = _setup(tmp_path, endpoint)
    run_file, _ = run_evaluation(
        deps2,
        _cfg(
            tmp_path,
            "heldout",
            "20261201T110001Z-heldout",
            dirty_paths=dirty,
            allow_dirty=True,
            notes="official",
        ),
    )
    assert (
        run_file.notes == "official; allow-dirty: uncommitted changes in src/aegis/prover/oracle/verdict.py"
    )


def test_dev_runs_do_not_need_a_lock(tmp_path: Path, endpoint: AttackerEndpoint) -> None:
    _write_split(tmp_path, "dev")
    deps, _, _ = _setup(tmp_path, endpoint)
    run_file, _ = run_evaluation(deps, _cfg(tmp_path, "dev"))
    assert not (tmp_path / "eval_data" / ds.LOCK_NAME).exists() and run_file.split == "dev"


def test_jsonl_sink_forwards_to_the_inner_sink(tmp_path: Path) -> None:
    inner = ListSink()
    sink = JsonlSink(tmp_path / "log", inner)
    finding = _finding()
    sink.save_finding(finding, "run-1")
    assert inner.findings == [finding]
    assert (
        json.loads((tmp_path / "log" / "findings.jsonl").read_text(encoding="utf-8"))["finding_id"]
        == finding.finding_id
    )
