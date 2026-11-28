"""Parallel trials (AEGIS_MAX_CONCURRENCY): same outcomes, same order, and run-stopping errors still stop."""

from __future__ import annotations

import threading
import time
from functools import partial

import pytest

from aegis.errors import ConfigError, TrialError
from aegis.prover.retest import TrialExclusion, run_trials


class _Result:
    """Stands in for an AttackResult: run_trials only passes outcomes through."""

    def __init__(self, rid: str) -> None:
        self.result_id = rid


def _job(rid: str, delay: float, fail: bool = False) -> _Result:
    time.sleep(delay)  # later jobs finish first: order must still follow submission
    if fail:
        raise TrialError(f"{rid} crashed")
    return _Result(rid)


def _jobs(n: int, fail_at: int | None = None) -> list[tuple[str, partial[_Result]]]:
    return [(f"r{i}", partial(_job, f"r{i}", 0.02 * (n - i), i == fail_at)) for i in range(n)]


@pytest.mark.parametrize("workers", [1, 4, 16])
def test_outcomes_keep_job_order_for_any_worker_count(workers: int) -> None:
    outcomes = run_trials(_jobs(6, fail_at=2), workers, "test")  # type: ignore[arg-type]
    labels = [o.result_id if isinstance(o, _Result) else f"x:{o.result_id}" for o in outcomes]  # type: ignore[union-attr]
    assert labels == ["r0", "r1", "x:r2", "r3", "r4", "r5"]
    assert isinstance(outcomes[2], TrialExclusion)


def test_trials_really_overlap_when_workers_allow() -> None:
    active = 0
    peak = 0
    lock = threading.Lock()

    def tracked(rid: str) -> _Result:
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        time.sleep(0.05)
        with lock:
            active -= 1
        return _Result(rid)

    run_trials([(f"r{i}", partial(tracked, f"r{i}")) for i in range(8)], 4, "test")  # type: ignore[misc]
    assert 2 <= peak <= 4


def test_run_stopping_error_propagates() -> None:
    def boom() -> _Result:
        raise ConfigError("budget exhausted")

    jobs = [("r0", partial(_job, "r0", 0.0)), ("r1", boom), ("r2", partial(_job, "r2", 0.0))]
    with pytest.raises(ConfigError, match="budget exhausted"):
        run_trials(jobs, 3, "test")  # type: ignore[arg-type]
