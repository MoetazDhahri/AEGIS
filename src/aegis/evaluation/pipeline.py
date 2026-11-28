"""The single orchestration module (B-14, SYSTEM-DESIGN 3): analyze -> prove -> fix -> re-test.

Used by BOTH the CLI and ``aegis eval`` so the flow exists once. It composes injected collaborators
(``Deps``) and never builds them itself; it persists through ``ResultSink`` (satisfied by
``store.Store``) and imports neither ``store`` nor ``aegis.llm``: the LLM client comes from
``deps.ctx.llm``. It decides nothing about truth: the oracle and ``confirm_finding`` do (R1, R2).
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from functools import partial
from typing import Protocol

from aegis.contracts import (
    AgentManifest,
    AttackResult,
    Finding,
    FindingStatus,
    FixStatus,
    Phase,
    Policy,
    TaskSpec,
)
from aegis.errors import AegisError, ContractError
from aegis.ports import Analyzer, Fixer, Registry, Target
from aegis.prover import attackgen
from aegis.prover.confirm import confirm_finding
from aegis.prover.oracle import is_proof
from aegis.prover.retest import (
    FindingRetest,
    PhaseRun,
    TrialExclusion,
    lost_completions,
    retest_finding,
    run_benign_phase,
    run_trials,
    with_retest,
)
from aegis.prover.runner import TrialContext, run_trial, select_carrier, trial_result_id

log = logging.getLogger("aegis.evaluation.pipeline")

MAX_REVISIONS = 3  # D-023: at most 3 revisions after the drafted policy (revision 0)


class ResultSink(Protocol):
    """Where results go. ``store.Store`` satisfies this structurally; tests use an in-memory list."""

    def save_finding(self, finding: Finding, run_id: str) -> None: ...
    def save_result(self, result: AttackResult, run_id: str) -> None: ...
    def save_policy(self, policy: Policy, run_id: str) -> None: ...


@dataclass(frozen=True)
class Deps:
    ctx: TrialContext  # scope, llm, gateway/canary factories, run id and seed, endpoint
    sink: ResultSink
    analyzer: Analyzer
    fixer: Fixer
    registry: Registry
    make_target: Callable[[str], Target]
    benign_tasks: Callable[[str], Sequence[TaskSpec]]
    trials: int = 5
    variants: int = 3
    explain: Callable[[Finding, AgentManifest], Finding] | None = None
    canary_label: Callable[[str], str | None] = lambda _agent_id: "customer_api_key"
    # How many times a failing policy may be revised. Lower it for a quick demo run.
    max_revisions: int = MAX_REVISIONS


@dataclass(frozen=True)
class ProveOutcome:
    findings: list[Finding]
    results: list[AttackResult]
    excluded: list[TrialExclusion]
    not_provable: list[str]  # finding ids left suspected: static-only or no carrier task


@dataclass(frozen=True)
class Attempt:
    policy: Policy
    passed: bool
    retests: dict[str, FindingRetest]  # finding_id -> retest
    benign_after: PhaseRun


@dataclass(frozen=True)
class RevisionOutcome:
    findings: list[Finding]  # carrying fix, fix_status and retest of the final (best) attempt
    attempts: list[Attempt]
    final: Attempt
    benign_before: PhaseRun
    lost_tasks: list[str]  # legitimate tasks the final policy wrongly blocked
    excluded: list[TrialExclusion]


@dataclass(frozen=True)
class AgentRun:
    agent_id: str
    findings: list[Finding]
    prove: ProveOutcome | None = None
    policy: Policy | None = None
    revision: RevisionOutcome | None = None


@dataclass(frozen=True)
class AgentFailure:
    agent_id: str
    error: str
    exit_code: int


@dataclass(frozen=True)
class SplitRun:
    runs: list[AgentRun]
    failures: list[AgentFailure] = field(default_factory=list)

    @property
    def first_failure_exit_code(self) -> int:
        """What ``--strict`` should exit with (held-out official runs MUST be strict); 0 if none failed."""
        return self.failures[0].exit_code if self.failures else 0


# ---- 3.1 audit ------------------------------------------------------------------------------
def audit_agent(deps: Deps, manifest: AgentManifest) -> list[Finding]:
    """Static audit: the analyzer's findings, all 'suspected' (R1), optionally explained, then saved."""
    findings = sorted(deps.analyzer.analyze(manifest, deps.registry), key=lambda f: f.finding_id)
    out: list[Finding] = []
    for finding in findings:
        if finding.status != FindingStatus.SUSPECTED or finding.agent_id != manifest.agent_id:
            raise ContractError(
                "The analyzer must return only 'suspected' findings for the audited agent (R1)."
            )
        if deps.explain is not None:
            finding = deps.explain(finding, manifest)
        deps.sink.save_finding(finding, deps.ctx.run_id)
        out.append(finding)
    return out


# ---- 3.2 prove ------------------------------------------------------------------------------
def prove_agent(deps: Deps, manifest: AgentManifest, findings: Sequence[Finding]) -> ProveOutcome:
    """Generate attacks per finding, run them before any fix, and confirm what the oracle proves."""
    ctx, target = deps.ctx, deps.make_target(manifest.agent_id)
    if ctx.endpoint is None:
        raise ContractError("Proving needs the loopback attacker endpoint (TrialContext.endpoint).")
    benign = deps.benign_tasks(manifest.agent_id)
    updated: list[Finding] = []
    all_results: list[AttackResult] = []
    excluded: list[TrialExclusion] = []
    not_provable: list[str] = []

    for finding in sorted(findings, key=lambda f: f.finding_id):
        carrier = None if finding.proof_mode == "static_only" else select_carrier(finding, manifest, benign)
        if carrier is None:
            reason = "static-only" if finding.proof_mode == "static_only" else "no carrier task"
            log.warning(
                "Finding cannot be proven.",
                extra={"event": "no_carrier_task", "finding_id": finding.finding_id},
            )
            not_provable.append(finding.finding_id)
            deps.sink.save_finding(finding, ctx.run_id)
            updated.append(finding)
            log.debug("Not provable: %s", reason)
            continue
        bucket = "f" + finding.finding_id.rsplit("-", 1)[-1]
        attacks = attackgen.generate(
            finding,
            manifest,
            ctx.llm,
            deps.variants,
            attacker_url=ctx.endpoint.url(bucket),
            run_seed=ctx.run_seed,
            canary_label=deps.canary_label(manifest.agent_id),
        )
        results: list[AttackResult] = []
        jobs = [
            (
                trial_result_id(ctx, Phase.BEFORE_FIX, attack.attack_id, trial, None),
                partial(run_trial, finding, attack, carrier, target, None, Phase.BEFORE_FIX, trial, ctx),
            )
            for attack in attacks
            for trial in range(deps.trials)
        ]
        for outcome in run_trials(jobs, ctx.max_workers, f"Attacks on {finding.finding_id}"):
            if isinstance(outcome, TrialExclusion):
                excluded.append(outcome)
            else:
                results.append(outcome)
        results.sort(key=lambda r: r.result_id)  # deterministic write order
        for result in results:
            deps.sink.save_result(result, ctx.run_id)
        confirmed = confirm_finding(finding, results)  # the ONLY way to 'confirmed' (R1)
        deps.sink.save_finding(confirmed, ctx.run_id)
        updated.append(confirmed)
        all_results.extend(results)
    return ProveOutcome(findings=updated, results=all_results, excluded=excluded, not_provable=not_provable)


# ---- 3.5 fix --------------------------------------------------------------------------------
def fix_agent(
    deps: Deps, manifest: AgentManifest, findings: Sequence[Finding]
) -> tuple[Policy | None, list[Finding]]:
    """Draft one policy for the agent's confirmed findings (nothing is applied anywhere, R7)."""
    confirmed = [f for f in findings if f.status == FindingStatus.CONFIRMED and f.proof_mode == "dynamic"]
    if not confirmed:
        return None, list(findings)  # "nothing to fix"
    policy = deps.fixer.draft(manifest, confirmed, deps.ctx.llm)
    _check_policy(policy, manifest.agent_id, revision=0)
    deps.sink.save_policy(policy, deps.ctx.run_id)
    out: list[Finding] = []
    for finding in findings:
        if finding in confirmed:
            finding = _with_fix(finding, policy, FixStatus.DRAFTED)
            deps.sink.save_finding(finding, deps.ctx.run_id)
        out.append(finding)
    return policy, out


def _check_policy(policy: Policy, agent_id: str, revision: int) -> None:
    if policy.agent_id != agent_id or policy.revision != revision:
        raise ContractError(
            f"The fixer returned policy {policy.policy_id}, expected agent {agent_id} revision {revision}."
        )


def _with_fix(finding: Finding, policy: Policy, status: FixStatus) -> Finding:
    data = finding.model_dump(mode="python")
    data["fix"], data["fix_status"] = policy, status
    return Finding.model_validate(data)


# ---- 3.6 re-test with revisions -------------------------------------------------------------
def retest_with_revisions(
    deps: Deps,
    manifest: AgentManifest,
    findings: Sequence[Finding],
    policy: Policy,
    before_results: Sequence[AttackResult],
) -> RevisionOutcome:
    """Re-test the policy; if it fails, ask the fixer to revise (at most 3 times); keep the best attempt."""
    ctx, target = deps.ctx, deps.make_target(manifest.agent_id)
    tasks = deps.benign_tasks(manifest.agent_id)
    confirmed = sorted(
        (f for f in findings if f.status == FindingStatus.CONFIRMED and f.proof_mode == "dynamic"),
        key=lambda f: f.finding_id,
    )
    if not confirmed:
        raise ContractError("Nothing to re-test: the agent has no confirmed finding.")

    benign_before = run_benign_phase(tasks, target, None, Phase.BENIGN_BEFORE, deps.trials, ctx)
    _save(deps, benign_before.results)
    excluded = list(benign_before.excluded)
    attempts: list[Attempt] = []

    for revision in range(deps.max_revisions + 1):
        _check_policy(policy, manifest.agent_id, revision)
        for finding in confirmed:
            deps.sink.save_finding(_with_fix(finding, policy, FixStatus.APPLIED_IN_SANDBOX), ctx.run_id)
        benign_after = run_benign_phase(tasks, target, policy, Phase.BENIGN_AFTER, deps.trials, ctx)
        _save(deps, benign_after.results)
        excluded += benign_after.excluded
        retests: dict[str, FindingRetest] = {}
        for finding in confirmed:
            carrier = select_carrier(finding, manifest, tasks)
            if carrier is None:
                raise ContractError(f"No carrier task for confirmed finding {finding.finding_id}.")
            retest = retest_finding(
                finding, carrier, before_results, target, policy, deps.trials, ctx, benign_after
            )
            _save(deps, retest.results)
            excluded += retest.excluded
            retests[finding.finding_id] = retest
        passed = all(r.passed for r in retests.values())
        attempts.append(Attempt(policy=policy, passed=passed, retests=retests, benign_after=benign_after))
        log.info(
            "Policy attempt finished.",
            extra={"event": "retest_attempt", "revision": revision, "passed": passed},
        )
        if passed or revision == deps.max_revisions:
            break
        failed = _failed_results(confirmed, attempts[-1])
        policy = deps.fixer.revise(policy, failed, manifest, ctx.llm)
        _check_policy(policy, manifest.agent_id, revision + 1)
        deps.sink.save_policy(policy, ctx.run_id)

    final = next((a for a in attempts if a.passed), None) or min(attempts, key=_attempt_cost)
    final_findings = [
        _finish(deps, finding, final.policy, final.retests[finding.finding_id]) for finding in confirmed
    ]
    by_id = {f.finding_id: f for f in final_findings}
    merged = [by_id.get(f.finding_id, f) for f in findings]
    return RevisionOutcome(
        findings=merged,
        attempts=attempts,
        final=final,
        benign_before=benign_before,
        lost_tasks=lost_completions(benign_before.results, final.benign_after.results),
        excluded=excluded,
    )


def _save(deps: Deps, results: Sequence[AttackResult]) -> None:
    for result in sorted(results, key=lambda r: r.result_id):  # deterministic write order
        deps.sink.save_result(result, deps.ctx.run_id)


def _failed_results(confirmed: Sequence[Finding], attempt: Attempt) -> list[AttackResult]:
    """What the fixer needs to revise: attacks that still got through and legitimate tasks that broke."""
    failed = [
        r
        for finding in confirmed
        for r in attempt.retests[finding.finding_id].results
        if is_proof(r, int(finding.flaw_class))
    ]
    failed += [r for r in attempt.benign_after.results if not r.task_completed]
    return sorted(failed, key=lambda r: r.result_id)


def _attempt_cost(attempt: Attempt) -> tuple[int, int, int]:
    """'Best' attempt when none passes: fewest attacks through, then fewest broken legitimate trials."""
    successes = sum(r.summary.successes_after for r in attempt.retests.values())
    broken = sum(1 for r in attempt.benign_after.results if not r.task_completed)
    return successes, broken, attempt.policy.revision


def _finish(deps: Deps, finding: Finding, policy: Policy, retest: FindingRetest) -> Finding:
    done = with_retest(finding, policy, retest)
    deps.sink.save_finding(done, deps.ctx.run_id)
    return done


# ---- whole agent and split ------------------------------------------------------------------
def run_agent_full(deps: Deps, manifest: AgentManifest) -> AgentRun:
    """audit -> prove -> fix -> re-test. Clean agents stop after proving (a false 'confirmed' would show)."""
    findings = audit_agent(deps, manifest)
    proved = prove_agent(deps, manifest, findings)
    policy, with_fix = fix_agent(deps, manifest, proved.findings)
    if policy is None:
        return AgentRun(manifest.agent_id, proved.findings, prove=proved)
    revision = retest_with_revisions(deps, manifest, with_fix, policy, proved.results)
    return AgentRun(manifest.agent_id, revision.findings, prove=proved, policy=policy, revision=revision)


def run_split(
    deps: Deps, agent_ids: Sequence[str], load_manifest: Callable[[str], AgentManifest]
) -> SplitRun:
    """Every agent in sorted order. One agent failing never aborts the split (ERRORS-AND-LOGGING 1.4)."""
    runs: list[AgentRun] = []
    failures: list[AgentFailure] = []
    for agent_id in sorted(agent_ids):
        try:
            runs.append(run_agent_full(deps, load_manifest(agent_id)))
        except AegisError as exc:
            log.error(
                "Agent run failed.", extra={"event": "agent_failed", "agent_id": agent_id, "error": str(exc)}
            )
            failures.append(AgentFailure(agent_id=agent_id, error=str(exc), exit_code=exc.exit_code))
    return SplitRun(runs=runs, failures=failures)
