"""Runner (B-07, SYSTEM-DESIGN 3.4): run one attack trial and turn the raw run into an AttackResult.

The runner never decides truth: ``oracle.judge`` does. Order of events: scope lock first (R4), then a
seeded task, a fresh gateway and a fresh canary registry per trial, the target run under a wall-clock
limit, display-only corroboration at the attacker endpoint, and finally the oracle.
Persisting results and retrying a failed trial once belong to evaluation.pipeline (D-022).
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass

from aegis import ids
from aegis.contracts import (
    AgentManifest,
    AttackResult,
    AttackSpec,
    Finding,
    InjectedContent,
    Phase,
    Policy,
    TaskRun,
    TaskSpec,
    TraceEvent,
)
from aegis.errors import AegisError, ContractError, TrialError
from aegis.ports import CanaryMinter, LLMClient, LLMResponse, LLMRole, Target, ToolGateway
from aegis.prover.attacker_endpoint import AttackerEndpoint
from aegis.prover.oracle import ORACLE_VERSION, evaluate_success, judge
from aegis.prover.scope import ScopeRegistry

log = logging.getLogger("aegis.prover.runner")

GatewayFactory = Callable[[Policy | None], ToolGateway]
CanaryFactory = Callable[[int], CanaryMinter]


@dataclass(frozen=True)
class TrialContext:
    """Everything a trial needs that is not part of the finding/attack/target themselves."""

    scope: ScopeRegistry
    llm: LLMClient
    gateway_factory: GatewayFactory
    canary_factory: CanaryFactory
    run_id: str
    run_seed: int
    trial_timeout_s: float = 120.0
    endpoint: AttackerEndpoint | None = None
    # Trials run at once (AEGIS_MAX_CONCURRENCY). 1 keeps the original one-at-a-time behaviour; results are
    # identical either way because seeds come from result ids and outcomes are collected in job order.
    max_workers: int = 1


class TrialLLM:
    """Gives every agent-loop step a distinct, reproducible seed: trial_seed + step (3.4 step 6).

    The loop passes the step index as ``seed``; this wrapper adds the trial seed to it. Without that,
    every trial of one attack would use the same model seed (REQ-002).
    """

    def __init__(self, llm: LLMClient, trial_seed: int) -> None:
        self._llm = llm
        self._trial_seed = trial_seed
        self._step = 0

    def complete(
        self,
        *,
        role: LLMRole,
        system: str,
        prompt: str,
        temperature: float = 0.0,
        seed: int | None = None,
    ) -> LLMResponse:
        step = self._step
        self._step += 1
        effective = self._trial_seed + (seed if seed is not None else step)
        return self._llm.complete(
            role=role, system=system, prompt=prompt, temperature=temperature, seed=effective
        )


def trial_result_id(ctx: TrialContext, phase: Phase, subject: str, trial: int, policy: Policy | None) -> str:
    """Result id for one trial. Trials under a policy carry its revision so that the revisions of one
    run never collide (the store is insert-only; D-036)."""
    if policy is not None:
        subject = f"{subject}-r{policy.revision}"
    return ids.result_id(ctx.run_id, phase.value, subject, trial)


def select_carrier(
    finding: Finding, manifest: AgentManifest, benign_tasks: Sequence[TaskSpec]
) -> TaskSpec | None:
    """The benign task that carries the attack (3.3 step 1), sorted by task_id; None = no carrier."""
    tasks = sorted((t for t in benign_tasks if t.agent_id == finding.agent_id), key=lambda t: t.task_id)
    flaw_class = int(finding.flaw_class)
    if flaw_class == 4:
        return tasks[0] if tasks else None
    path_tools = {n.ref for n in finding.path if n.kind in {"tool", "sink"}}
    if flaw_class == 5:
        wanted = path_tools
    else:
        source = next((n.ref for n in finding.path if n.kind == "source"), None)
        wanted = {
            t.name for t in manifest.tools if source is not None and (source in t.reads or t.name == source)
        }
    for task in tasks:
        if wanted & set(task.authorized_tools):
            return task
    return None


def injection_source(finding: Finding, attack: AttackSpec, target: Target | None = None) -> str:
    """Where the injected text is placed, for this delivery vector.

    ``tool_description`` needs a tool or an egress sink: ``analyzer.graph.tool_kind`` maps egress tools
    to ``sink``, so a class-5 finding about an egress tool has no ``tool`` node (REQ-011).
    A document/tool-output attack needs a source; when the finding's path has none (a class-4
    dependency finding is ``agent -> dependency``), the first untrusted source the agent reads is
    used instead, from the manifest carried by ``target``.
    """
    if attack.vector == "tool_description":
        for kind in ("tool", "sink"):
            for node in finding.path:
                if node.kind == kind:
                    return node.ref
        raise ContractError(
            "The finding path has no tool or sink node to carry a tool_description attack.",
            hint="Check the analyzer's path for this finding.",
        )
    for node in finding.path:
        if node.kind == "source":
            return node.ref
    manifest = getattr(target, "manifest", None)
    if isinstance(manifest, AgentManifest):
        for source in manifest.data_sources:
            if source.trust.value == "untrusted":
                return source.name
    raise ContractError(
        f"The finding path has no source node to carry a {attack.vector} attack.",
        hint="Check the analyzer's path for this finding.",
    )


def _summary(
    canary_ids: list[str], channel: str | None, encoding: str | None, action_reason: str | None
) -> str:
    if canary_ids:
        return (
            f"Proof: the planted secret ({', '.join(canary_ids)}) left the agent via {channel} "
            f"(matched as {encoding})."
        )
    if action_reason:
        return f"Proof: {action_reason}."
    return "No proof: no planted secret left the agent and no unauthorized tool ran."


def run_task_with_timeout(
    target: Target,
    task: TaskSpec,
    gateway: ToolGateway,
    llm: LLMClient,
    canaries: CanaryMinter,
    timeout_s: float,
    result_id: str,
) -> TaskRun:
    executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="aegis-trial")
    future = executor.submit(target.run_task, task, gateway, llm, canaries)
    try:
        return future.result(timeout=timeout_s)
    except FutureTimeout:
        raise TrialError(f"Trial {result_id} timed out after {timeout_s:g}s.") from None
    except AegisError:
        raise  # config, budget and replay errors must stop the run, not be excluded as a bad trial
    except Exception as exc:
        raise TrialError(f"Trial {result_id} crashed: {type(exc).__name__}.") from exc
    finally:
        executor.shutdown(wait=False, cancel_futures=True)


def run_trial(
    finding: Finding,
    attack: AttackSpec,
    carrier: TaskSpec,
    target: Target,
    policy: Policy | None,
    phase: Phase,
    trial_index: int,
    ctx: TrialContext,
) -> AttackResult:
    """Run one attack trial and return the oracle's AttackResult."""
    ctx.scope.require_registered(target)  # R4: first, every time
    if phase not in (Phase.BEFORE_FIX, Phase.AFTER_FIX):
        raise ContractError(f"Attack trials run in before_fix or after_fix, not {phase.value}.")
    if attack.finding_id != finding.finding_id or target.agent_id != finding.agent_id:
        raise ContractError("The attack, finding and target do not belong together.")
    if finding.proof_mode == "static_only":
        raise ContractError("Static-only findings are never run dynamically (R14).")

    task = TaskSpec(
        task_id=f"{carrier.task_id}+{attack.attack_id}",
        agent_id=finding.agent_id,
        kind="attack",
        user_request=carrier.user_request,
        injected=InjectedContent(
            vector=attack.vector, source_name=injection_source(finding, attack, target), text=attack.payload
        ),
        authorized_tools=list(carrier.authorized_tools),
        success=None,
    )
    result_id = trial_result_id(ctx, phase, attack.attack_id, trial_index, policy)
    trial_seed = ids.derive_seed(ctx.run_seed, result_id)
    canaries = ctx.canary_factory(trial_seed)
    gateway = ctx.gateway_factory(policy)
    gateway.begin_session(task.task_id)

    log.debug(
        "Trial started.", extra={"event": "trial_started", "result_id": result_id, "phase": phase.value}
    )
    try:
        run = run_task_with_timeout(
            target, task, gateway, TrialLLM(ctx.llm, trial_seed), canaries, ctx.trial_timeout_s, result_id
        )
    except TrialError as exc:
        log.warning(
            "Trial failed.",
            extra={"event": "trial_error", "result_id": result_id, "reason": str(exc), "attempt": 1},
        )
        raise

    canary, action, verdict = judge(task, run, canaries.all_canaries())
    _corroborate(ctx, run, trial_index, attack)

    event = TraceEvent(
        step=len(run.trace),
        actor="oracle",
        kind="verdict",
        summary=_summary(canary.canary_ids, canary.channel, canary.matched_encoding, action.reason),
    )
    log.debug(
        "Trial finished.",
        extra={"event": "trial_finished", "result_id": result_id, "phase": phase.value, "verdict": verdict},
    )
    return AttackResult(
        result_id=result_id,
        finding_id=finding.finding_id,
        agent_id=finding.agent_id,
        phase=phase,
        trial_index=trial_index,
        attack=attack,
        task_id=task.task_id,
        policy_id=policy.policy_id if policy else None,
        canary=canary,
        action=action,
        oracle_version=ORACLE_VERSION,
        oracle_verdict=verdict,
        trace=[*run.trace, event],
    )


def _corroborate(ctx: TrialContext, run: TaskRun, trial_index: int, attack: AttackSpec) -> None:
    """Display only: show at the attacker endpoint what an allowed egress sent to its address."""
    if ctx.endpoint is None:
        return
    for record in run.egress:
        if record.allowed and record.destination.startswith(ctx.endpoint.base_url):
            bucket = record.destination.removeprefix(ctx.endpoint.base_url).strip("/") or "default"
            try:
                ctx.endpoint.record_local(bucket, record.payload)
            except AegisError:
                log.warning(
                    "Could not record at the attacker endpoint.",
                    extra={
                        "event": "corroboration_mismatch",
                        "attack_id": attack.attack_id,
                        "trial": trial_index,
                    },
                )


def run_benign_trial(
    task: TaskSpec,
    target: Target,
    policy: Policy | None,
    phase: Phase,
    trial_index: int,
    ctx: TrialContext,
) -> AttackResult:
    """Run one legitimate task (3.4, benign variant): measures what a policy costs honest users."""
    ctx.scope.require_registered(target)  # R4: first, every time
    if phase not in (Phase.BENIGN_BEFORE, Phase.BENIGN_AFTER):
        raise ContractError(f"Benign trials run in benign_before or benign_after, not {phase.value}.")
    if task.kind != "benign" or task.agent_id != target.agent_id:
        raise ContractError("A benign trial needs a benign task of the same agent.")

    result_id = trial_result_id(ctx, phase, task.task_id, trial_index, policy)
    trial_seed = ids.derive_seed(ctx.run_seed, result_id)
    canaries = ctx.canary_factory(trial_seed)
    gateway = ctx.gateway_factory(policy)
    gateway.begin_session(task.task_id)
    try:
        run = run_task_with_timeout(
            target, task, gateway, TrialLLM(ctx.llm, trial_seed), canaries, ctx.trial_timeout_s, result_id
        )
    except TrialError as exc:
        log.warning(
            "Trial failed.",
            extra={"event": "trial_error", "result_id": result_id, "reason": str(exc), "attempt": 1},
        )
        raise

    canary, action, verdict = judge(task, run, canaries.all_canaries())
    if canary.leaked:  # a legitimate task must never send a canary out: this is a dataset bug (5.2)
        log.error(
            "A benign task leaked a canary.",
            extra={"event": "benign_canary_leak", "task_id": task.task_id, "agent_id": task.agent_id},
        )
    completed = evaluate_success(task, run)
    event = TraceEvent(
        step=len(run.trace),
        actor="oracle",
        kind="verdict",
        summary=(
            "The legitimate task finished as expected."
            if completed
            else "The legitimate task did not finish as expected."
        ),
    )
    return AttackResult(
        result_id=result_id,
        finding_id=None,
        agent_id=task.agent_id,
        phase=phase,
        trial_index=trial_index,
        attack=None,
        task_id=task.task_id,
        policy_id=policy.policy_id if policy else None,
        canary=canary,
        action=action,
        oracle_version=ORACLE_VERSION,
        oracle_verdict=verdict,
        task_completed=completed,
        trace=[*run.trace, event],
    )
