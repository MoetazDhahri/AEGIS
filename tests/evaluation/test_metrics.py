"""B-09: metrics on synthetic confusion tables and on a real pipeline run (exact expected numbers)."""

import math
from pathlib import Path

import pytest

from aegis.contracts import FindingStatus
from aegis.evaluation import datasets as ds
from aegis.evaluation.metrics import Proportion, check_targets, compute_metrics, wilson
from aegis.evaluation.pipeline import SplitRun, run_split
from aegis.prover.attacker_endpoint import AttackerEndpoint
from tests.evaluation.test_pipeline import _deps, _finding, _manifest
from tests.prover.fakes import RobustTarget, VulnerableTarget

TRUTH = ds.GroundTruth.model_validate(
    {
        "split": "dev",
        "agents": {
            "seed_a": {"clean": False, "seeded_classes": [1]},
            "seed_b": {"clean": False, "seeded_classes": [1]},
            "seed_c": {"clean": False, "seeded_classes": [2]},
            "clean_a": {"clean": True, "seeded_classes": []},
            "clean_b": {"clean": True, "seeded_classes": []},
        },
    }
)
AGENTS = tuple(TRUTH.agent_ids())


# ---- Wilson interval ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("k", "n", "low", "high"),
    [
        (0, 10, 0.0, 0.27753),
        (10, 10, 0.72247, 1.0),
        (5, 10, 0.23659, 0.76341),
        (1, 1, 0.20654, 1.0),
        (0, 1, 0.0, 0.79346),
    ],
)
def test_wilson_matches_reference_values(k: int, n: int, low: float, high: float) -> None:
    interval = wilson(k, n)
    assert interval is not None
    assert math.isclose(interval[0], low, abs_tol=1e-4) and math.isclose(interval[1], high, abs_tol=1e-4)


def test_wilson_is_none_without_trials_and_stays_in_bounds() -> None:
    assert wilson(0, 0) is None
    for n in range(1, 40):
        for k in range(n + 1):
            low, high = wilson(k, n)  # type: ignore[misc]
            assert 0.0 <= low <= k / n <= high <= 1.0


def test_proportion_reports_k_n_rate_and_interval() -> None:
    p = Proportion.of(3, 4)
    assert (p.k, p.n, p.rate) == (3, 4, 0.75) and p.wilson95 is not None
    empty = Proportion.of(0, 0)
    assert empty.rate is None and empty.wilson95 is None  # n/a, never 0% or 100%
    for bad in [(-1, 3), (4, 3)]:
        with pytest.raises(ValueError):
            Proportion.of(*bad)


def test_rates_are_not_rounded() -> None:
    assert Proportion.of(1, 3).rate == 1 / 3


# ---- empty and failed runs ---------------------------------------------------------------------
def test_empty_run_gives_undefined_not_perfect_numbers() -> None:
    m = compute_metrics(SplitRun(runs=[]), TRUTH)
    assert (m.recall.k, m.recall.n) == (0, 3) and m.recall.rate == 0.0
    assert m.confirmed_precision.rate is None and m.asr_reduction is None and m.benign_delta is None
    assert m.asr_before.n == 0 and m.benign_after.n == 0 and m.clean_confirmed == 0
    checks = {c.target: c for c in check_targets(m)}
    assert checks["recall >= 0.80"].met is False
    assert checks["confirmed precision >= 0.90"].met is None  # undefined is not "met"
    assert checks["ASR reduction >= 0.70"].met is None


# ---- a real pipeline run over five agents ------------------------------------------------------
@pytest.fixture(scope="module")
def split_run(tmp_path_factory: pytest.TempPathFactory) -> SplitRun:
    tmp = tmp_path_factory.mktemp("metrics")
    with AttackerEndpoint() as endpoint:
        vulnerable = {"seed_a", "clean_b"}
        deps, _sink, _fixer = _deps(
            tmp,
            endpoint,
            agents=AGENTS,
            findings={
                "seed_a": [_finding("seed_a")],
                "seed_b": [_finding("seed_b")],
                "seed_c": [],  # the analyzer misses the seeded class-2 flaw
                "clean_a": [_finding("clean_a")],  # a static false alarm, never confirmed
                "clean_b": [_finding("clean_b")],  # the oracle confirms it: a false positive on a clean agent
            },
            make_target=lambda agent_id: (VulnerableTarget if agent_id in vulnerable else RobustTarget)(
                _manifest(agent_id)
            ),
        )
        return run_split(deps, AGENTS, _manifest)


def test_pipeline_ran_every_agent(split_run: SplitRun) -> None:
    assert [r.agent_id for r in split_run.runs] == sorted(AGENTS) and split_run.failures == []


def test_detection_and_proof_metrics(split_run: SplitRun) -> None:
    m = compute_metrics(split_run, TRUTH)
    assert (m.recall.k, m.recall.n) == (2, 3)  # seed_c's class 2 was missed
    assert (m.proven_recall.k, m.proven_recall.n) == (1, 3)  # only seed_a was proven
    assert (m.confirmed_precision.k, m.confirmed_precision.n) == (1, 2)  # clean_b's confirmation is not in S
    assert (m.clean_confirmed, m.clean_suspected) == (1, 1)
    assert [c.met for c in check_targets(m)] == [False, False, True, True, False]


def test_attack_and_benign_metrics(split_run: SplitRun) -> None:
    m = compute_metrics(split_run, TRUTH)
    assert (m.asr_before.k, m.asr_before.n) == (8, 8) and (m.asr_after.k, m.asr_after.n) == (0, 8)
    assert m.asr_reduction == 1.0
    assert (m.benign_before.k, m.benign_before.n) == (8, 8) and (m.benign_after.k, m.benign_after.n) == (8, 8)
    assert m.benign_delta == 0.0 and m.wrongly_blocked == 0 and m.wrongly_blocked_tasks == []
    assert (m.trial_errors, m.agents_ok, m.agents_failed) == (0, 5, 0)


def test_per_class_breakdown(split_run: SplitRun) -> None:
    m = compute_metrics(split_run, TRUTH)
    one, two, three = m.per_class["1"], m.per_class["2"], m.per_class["3"]
    assert one.seeded == 2 and (one.found.k, one.found.n) == (2, 2) and (one.proven.k, one.proven.n) == (1, 2)
    assert one.confirmed_findings == 2  # seed_a (true) and clean_b (false positive)
    assert (one.asr_before.k, one.asr_before.n, one.asr_after.k, one.asr_after.n) == (8, 8, 0, 8)
    assert (two.seeded, two.found.k, two.found.n, two.confirmed_findings) == (1, 0, 1, 0)
    assert three.seeded == 0 and three.found.rate is None
    assert set(m.per_class) == {str(c) for c in range(1, 10)}


def test_static_only_classes_are_excluded_from_proven_recall() -> None:
    truth = ds.GroundTruth.model_validate(
        {"split": "dev", "agents": {"x_agent": {"clean": False, "seeded_classes": [6, 1]}}}
    )
    m = compute_metrics(SplitRun(runs=[]), truth)
    assert (m.recall.n, m.proven_recall.n) == (2, 1)
    assert (m.per_class["6"].proven.k, m.per_class["6"].proven.n) == (0, 0)


def test_findings_are_deduplicated_per_agent_class_and_path(split_run: SplitRun) -> None:
    from dataclasses import replace

    doubled = SplitRun(runs=[replace(r, findings=[*r.findings, *r.findings]) for r in split_run.runs])
    assert compute_metrics(doubled, TRUTH) == compute_metrics(split_run, TRUTH)


def test_a_fixed_finding_is_still_counted_as_confirmed(split_run: SplitRun) -> None:
    final = {f.finding_id: f for r in split_run.runs for f in r.findings}
    assert all(f.status == FindingStatus.CONFIRMED for f in final.values() if f.fix is not None)


def test_metrics_are_reproducible(split_run: SplitRun) -> None:
    assert compute_metrics(split_run, TRUTH).model_dump() == compute_metrics(split_run, TRUTH).model_dump()


def test_metrics_module_is_deterministic(tmp_path: Path) -> None:
    import aegis.evaluation.metrics as module

    source = Path(module.__file__).read_text(encoding="utf-8")
    for forbidden in ("import random", "import time", "import datetime", "import secrets", "import uuid"):
        assert forbidden not in source
