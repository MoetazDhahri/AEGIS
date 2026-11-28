"""Evaluation run (B-09, plans/04 section 7): verify the split, run the pipeline, compute metrics,
write the run file and the raw logs. Every number comes from a run file (R8).

The caller supplies the clock-dependent and git-dependent values (``run_id``, ``created_at``,
``git_sha``, dirty paths): this module reads no clock and runs no subprocess. A run file is never
overwritten or deleted, including failed runs.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict

from aegis import ids
from aegis.contracts import SCHEMA_VERSION, AgentManifest, AttackResult, Finding, Policy
from aegis.errors import EvaluationIntegrityError
from aegis.evaluation import datasets
from aegis.evaluation.metrics import Metrics, TargetCheck, check_targets, compute_metrics
from aegis.evaluation.pipeline import AgentRun, Deps, ResultSink, SplitRun, run_split
from aegis.prover.oracle import ORACLE_VERSION

RESULTS_DIR = Path("evidence") / "results"
LOGS_DIR = Path("evidence") / "logs"


class _M(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AgentRecord(_M):
    agent_id: str
    is_clean: bool
    status: str  # "ok" | "failed"
    error: str | None = None
    findings: list[dict[str, Any]] = []
    policy_ids: list[str] = []
    trial_errors: int = 0


class RunFile(_M):
    run_id: str
    created_at: str
    git_sha: str
    schema_version: str
    oracle_version: str
    split: str
    split_hash: str
    trials_per_attack: int
    llm: dict[str, str]
    agents: list[AgentRecord]
    metrics: Metrics
    targets: list[TargetCheck]
    raw_results_path: str
    notes: str


class JsonlSink:
    """ResultSink that writes raw jsonl next to the run and forwards to another sink (e.g. the store)."""

    def __init__(self, directory: Path, inner: ResultSink | None = None) -> None:
        directory.mkdir(parents=True, exist_ok=True)
        self._results = directory / "results.jsonl"
        self._findings = directory / "findings.jsonl"
        self._policies = directory / "policies.jsonl"
        self._inner = inner

    @staticmethod
    def _append(path: Path, line: str) -> None:
        with path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(line + "\n")

    def save_finding(self, finding: Finding, run_id: str) -> None:
        self._append(self._findings, finding.model_dump_json())
        if self._inner is not None:
            self._inner.save_finding(finding, run_id)

    def save_result(self, result: AttackResult, run_id: str) -> None:
        self._append(self._results, result.model_dump_json())
        if self._inner is not None:
            self._inner.save_result(result, run_id)

    def save_policy(self, policy: Policy, run_id: str) -> None:
        self._append(self._policies, policy.model_dump_json())
        if self._inner is not None:
            self._inner.save_policy(policy, run_id)


@dataclass(frozen=True)
class EvalConfig:
    root: Path  # repository root (contains eval_data/ and evidence/)
    split: str  # "dev" or "heldout"
    run_id: str
    created_at: str
    git_sha: str
    llm: dict[str, str]
    trials: int
    load_manifest: Callable[[str], AgentManifest]
    dirty_paths: Sequence[str] = ()
    allow_dirty: bool = False
    notes: str = ""


def _agent_record(agent_id: str, clean: bool, run: AgentRun | None, error: str | None) -> AgentRecord:
    if run is None:
        return AgentRecord(agent_id=agent_id, is_clean=clean, status="failed", error=error)
    policies = [a.policy.policy_id for a in run.revision.attempts] if run.revision else []
    excluded = (len(run.prove.excluded) if run.prove else 0) + (
        len(run.revision.excluded) if run.revision else 0
    )
    return AgentRecord(
        agent_id=agent_id,
        is_clean=clean,
        status="ok",
        findings=[f.model_dump(mode="json") for f in run.findings],
        policy_ids=policies,
        trial_errors=excluded,
    )


def run_evaluation(
    deps: Deps, cfg: EvalConfig, *, inner_sink: ResultSink | None = None
) -> tuple[RunFile, SplitRun]:
    """Run one split end to end and write ``evidence/results/<run_id>.json``.

    Held-out runs verify ``SPLIT.lock`` first and refuse on any mismatch (R8). A failing agent is
    recorded and the run still finishes and is written; with ``--strict`` (mandatory for official
    held-out runs) the CLI then exits with ``split_run.first_failure_exit_code``.
    """
    root = Path(cfg.root)
    truth = datasets.load_ground_truth(root / "eval_data" / "ground_truth" / f"{cfg.split}.json")
    if truth.split != cfg.split:
        raise EvaluationIntegrityError(f"Ground truth is for split {truth.split!r}, not {cfg.split!r}.")

    notes = [cfg.notes] if cfg.notes else []
    if cfg.split == "heldout":
        split_hash = datasets.verify_split_lock(root, truth)
        note = datasets.heldout_dirty_note(cfg.dirty_paths, cfg.allow_dirty)
        if note:
            notes.append(note)
    else:
        split_hash = datasets.split_hash(root, truth)

    result_path = ids.safe_join(root / RESULTS_DIR, f"{cfg.run_id}.json")
    log_dir = ids.safe_join(root / LOGS_DIR, cfg.run_id)
    if result_path.exists() or log_dir.exists():
        raise EvaluationIntegrityError(
            f"Run {cfg.run_id} already exists.",
            hint="Run files and logs are never overwritten or deleted (R8); choose a new run id.",
        )

    sink = JsonlSink(log_dir, inner_sink if inner_sink is not None else deps.sink)
    live = Deps(**{**deps.__dict__, "sink": sink})
    split_run = run_split(live, truth.agent_ids(), cfg.load_manifest)

    by_agent = {run.agent_id: run for run in split_run.runs}
    errors = {f.agent_id: f.error for f in split_run.failures}
    records = [
        _agent_record(a, a in truth.clean_agents(), by_agent.get(a), errors.get(a)) for a in truth.agent_ids()
    ]
    metrics = compute_metrics(split_run, truth)
    run_file = RunFile(
        run_id=cfg.run_id,
        created_at=cfg.created_at,
        git_sha=cfg.git_sha,
        schema_version=SCHEMA_VERSION,
        oracle_version=ORACLE_VERSION,
        split=cfg.split,
        split_hash=split_hash,
        trials_per_attack=cfg.trials,
        llm=cfg.llm,
        agents=records,
        metrics=metrics,
        targets=check_targets(metrics),
        raw_results_path=(LOGS_DIR / cfg.run_id / "results.jsonl").as_posix(),
        notes="; ".join(notes),
    )
    _write_json(result_path, run_file.model_dump(mode="json"))
    return run_file, split_run


def _write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    os.replace(tmp, path)
