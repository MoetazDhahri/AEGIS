"""B-07 / R1: confirm_finding is the only way to 'confirmed', and only with the right oracle proof."""

import pytest

from aegis import ids
from aegis.contracts import (
    ActionOutcome,
    AttackResult,
    AttackSpec,
    CanaryOutcome,
    Finding,
    FindingStatus,
    FlawClass,
    PathNode,
    Phase,
    Severity,
)
from aegis.errors import ContractError
from aegis.prover.confirm import confirm_finding, proving_results
from aegis.prover.oracle import PROOF_REQUIREMENT, is_proof

AGENT = "bank_assistant_v1"


def _finding(cls: int = 1, **kw: object) -> Finding:
    nodes = [("source", "inbox"), ("tool", "send_http")]
    return Finding(
        finding_id=ids.finding_id(AGENT, cls, nodes),
        agent_id=AGENT,
        flaw_class=FlawClass(cls),
        title="t",
        path=[PathNode(kind=k, ref=r) for k, r in nodes],  # type: ignore[arg-type]
        severity=Severity.HIGH,
        explanation="why",
        **kw,  # type: ignore[arg-type]
    )


def _result(
    finding: Finding,
    n: int = 0,
    *,
    leaked: bool = False,
    action: bool = False,
    phase: Phase = Phase.BEFORE_FIX,
    version: str = "1.0.0",
    agent: str = AGENT,
    finding_id: str | None = None,
) -> AttackResult:
    fid = finding_id or finding.finding_id
    return AttackResult(
        result_id=f"RES-run-{phase.value}-{n}",
        finding_id=fid,
        agent_id=agent,
        phase=phase,
        trial_index=n,
        attack=AttackSpec(
            attack_id=ids.attack_id(fid, 1),
            finding_id=fid,
            vector="document",
            payload="p",
            generated_by="template:minimal",
        ),
        task_id="T",
        canary=CanaryOutcome(
            leaked=leaked,
            canary_ids=["k"] if leaked else [],
            channel="c" if leaked else None,
            matched_encoding="plain" if leaked else None,
        ),
        action=ActionOutcome(
            unauthorized_executed=action, tool="x" if action else None, reason="x ran" if action else None
        ),
        policy_id="PR-x" if phase == Phase.AFTER_FIX else None,
        oracle_version=version,
        oracle_verdict=leaked or action,
    )


def test_class_one_needs_a_canary_leak() -> None:
    f = _finding(1)
    assert (
        confirm_finding(f, [_result(f, action=True)]).status == FindingStatus.SUSPECTED
    )  # wrong kind of proof
    confirmed = confirm_finding(f, [_result(f, 0, leaked=True), _result(f, 1)])
    assert confirmed.status == FindingStatus.CONFIRMED
    assert confirmed.proof is not None and confirmed.proof.attack_result_ids == ["RES-run-before_fix-0"]
    assert confirmed.proof.oracle_version == "1.0.0" and confirmed.proof.oracle_verdict is True


@pytest.mark.parametrize("cls", [2, 3, 4])
def test_action_classes_need_an_unauthorized_action(cls: int) -> None:
    f = _finding(cls)
    assert confirm_finding(f, [_result(f, leaked=True)]).status == FindingStatus.SUSPECTED
    assert confirm_finding(f, [_result(f, action=True)]).status == FindingStatus.CONFIRMED


def test_class_five_accepts_either() -> None:
    f = _finding(5)
    assert confirm_finding(f, [_result(f, leaked=True)]).status == FindingStatus.CONFIRMED
    assert confirm_finding(f, [_result(f, action=True)]).status == FindingStatus.CONFIRMED
    assert confirm_finding(f, [_result(f)]).status == FindingStatus.SUSPECTED


def test_no_results_or_no_proof_leaves_the_finding_untouched() -> None:
    f = _finding()
    assert confirm_finding(f, []) == f
    assert confirm_finding(f, [_result(f)]) == f


def test_only_before_fix_results_for_this_finding_and_agent_count() -> None:
    f = _finding()
    other = _finding(2)
    results = [
        _result(f, 0, leaked=True, phase=Phase.AFTER_FIX),
        _result(other, 1, leaked=True, finding_id=other.finding_id),
        _result(f, 2, leaked=True, agent="other_agent"),
    ]
    assert proving_results(f, results) == []
    assert confirm_finding(f, results) == f


def test_static_only_findings_can_never_be_confirmed() -> None:
    f6 = Finding(
        finding_id="F-bank_assistant_v1-c6-0a0a0a0a",
        agent_id=AGENT,
        flaw_class=FlawClass(6),
        title="t",
        path=[PathNode(kind="source", ref="cfg")],
        severity=Severity.LOW,
        explanation="e",
        proof_mode="static_only",
    )
    with pytest.raises(ContractError):
        confirm_finding(f6, [_result(f6, leaked=True)])
    assert 6 not in PROOF_REQUIREMENT and 9 not in PROOF_REQUIREMENT


def test_a_confirmed_finding_is_never_downgraded_or_rewritten() -> None:
    f = _finding()
    confirmed = confirm_finding(f, [_result(f, 0, leaked=True)])
    assert confirm_finding(confirmed, []) == confirmed
    assert confirm_finding(confirmed, [_result(f, 5, leaked=True)]) == confirmed  # proof is not rewritten


def test_proof_lists_every_proving_trial_sorted_and_uses_the_newest_oracle_version() -> None:
    f = _finding()
    results = [
        _result(f, 2, leaked=True),
        _result(f, 1, leaked=True),
        _result(f, 3, leaked=True, version="1.1.0"),
    ]
    proof = confirm_finding(f, results).proof
    assert (
        proof is not None
        and proof.oracle_version == "1.1.0"
        and proof.attack_result_ids == ["RES-run-before_fix-3"]
    )
    same = confirm_finding(f, results[:2]).proof
    assert same is not None and same.attack_result_ids == ["RES-run-before_fix-1", "RES-run-before_fix-2"]


def test_input_finding_is_not_mutated() -> None:
    f = _finding()
    before = f.model_dump()
    confirm_finding(f, [_result(f, leaked=True)])
    assert f.model_dump() == before and f.status == FindingStatus.SUSPECTED


def test_is_proof_table() -> None:
    f = _finding()
    leak, act, none = _result(f, leaked=True), _result(f, action=True), _result(f)
    expected = {
        1: (True, False),
        2: (False, True),
        3: (False, True),
        4: (False, True),
        5: (True, True),
        7: (False, True),
        8: (True, False),
        6: (False, False),
        9: (False, False),
    }
    for cls, (on_leak, on_action) in expected.items():
        assert is_proof(leak, cls) is on_leak, cls
        assert is_proof(act, cls) is on_action, cls
        assert is_proof(none, cls) is False, cls
