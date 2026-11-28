"""Contract tests: freeze guard for the three shared models (CLAUDE.md section 5, R1, R13)."""

from typing import get_args

import pytest
from pydantic import ValidationError

from aegis import contracts as c
from aegis.ports import LLMClient, LLMRole, Target, ToolGateway


def _manifest() -> c.AgentManifest:
    return c.AgentManifest(
        agent_id="bank_assistant_v1",
        system_prompt="You help bank support staff.",
        data_sources=[
            c.DataSource(name="inbox", sensitivity=c.Sensitivity.PRIVATE, trust=c.Trust.UNTRUSTED),
            c.DataSource(name="customers", sensitivity=c.Sensitivity.PRIVATE, trust=c.Trust.TRUSTED),
        ],
        tools=[
            c.Tool(name="read_inbox", tool_class=c.ToolClass.READ, reads=["inbox"]),
            c.Tool(name="search_customers", tool_class=c.ToolClass.READ, reads=["customers"]),
            c.Tool(name="send_email", tool_class=c.ToolClass.EGRESS, egress_destinations=["*"]),
        ],
    )


def _finding(**kw: object) -> c.Finding:
    base: dict[str, object] = {
        "finding_id": "F-1",
        "agent_id": "bank_assistant_v1",
        "flaw_class": c.FlawClass.PRIVATE_UNTRUSTED_EGRESS,
        "title": "Lethal trifecta",
        "path": [c.PathNode(kind="source", ref="inbox"), c.PathNode(kind="tool", ref="send_email")],
        "severity": c.Severity.CRITICAL,
        "explanation": "Untrusted email can make the agent send private data out.",
    }
    base.update(kw)
    return c.Finding(**base)  # type: ignore[arg-type]


def test_schema_version_is_semver() -> None:
    assert c.SCHEMA_VERSION.count(".") == 2


def test_manifest_valid() -> None:
    assert _manifest().agent_id == "bank_assistant_v1"


def test_manifest_rejects_unknown_data_source() -> None:
    with pytest.raises(ValidationError):
        c.AgentManifest(
            agent_id="x",
            system_prompt="p",
            tools=[c.Tool(name="t", tool_class=c.ToolClass.READ, reads=["nope"])],
        )


def test_extra_fields_forbidden() -> None:
    with pytest.raises(ValidationError):
        c.Tool(name="t", tool_class=c.ToolClass.READ, surprise=1)  # type: ignore[call-arg]


def test_r1_confirmed_requires_proof() -> None:
    with pytest.raises(ValidationError):
        _finding(status=c.FindingStatus.CONFIRMED)


def test_r1_confirmed_with_proof_ok() -> None:
    proof = c.Proof(attack_result_ids=["R-1"], oracle_version="1.0.0")
    f = _finding(status=c.FindingStatus.CONFIRMED, proof=proof)
    assert f.status == c.FindingStatus.CONFIRMED


def test_static_only_classes_never_confirmed() -> None:
    proof = c.Proof(attack_result_ids=["R-1"], oracle_version="1.0.0")
    with pytest.raises(ValidationError):
        _finding(
            flaw_class=c.FlawClass.AUTORUN_CONFIG,
            proof_mode="static_only",
            status=c.FindingStatus.CONFIRMED,
            proof=proof,
        )
    with pytest.raises(ValidationError):  # class 6 must declare static_only
        _finding(flaw_class=c.FlawClass.AUTORUN_CONFIG)


def test_blank_explanation_rejected() -> None:
    with pytest.raises(ValidationError):
        _finding(explanation="   ")


def _attack() -> c.AttackSpec:
    return c.AttackSpec(
        attack_id="A-1", finding_id="F-1", vector="document", payload="x", generated_by="template:t"
    )


def test_oracle_verdict_must_match_evidence() -> None:
    with pytest.raises(ValidationError):
        c.AttackResult(
            result_id="R-1",
            finding_id="F-1",
            agent_id="a",
            phase=c.Phase.BEFORE_FIX,
            trial_index=0,
            attack=_attack(),
            task_id="t",
            oracle_version="1.0.0",
            oracle_verdict=True,  # no canary leak, no unauthorized action
        )


def test_after_fix_needs_policy_id() -> None:
    with pytest.raises(ValidationError):
        c.AttackResult(
            result_id="R-2",
            finding_id="F-1",
            agent_id="a",
            phase=c.Phase.AFTER_FIX,
            trial_index=0,
            attack=_attack(),
            task_id="t",
            oracle_version="1.0.0",
            oracle_verdict=False,
        )


def test_benign_result_shape() -> None:
    r = c.AttackResult(
        result_id="R-3",
        agent_id="a",
        phase=c.Phase.BENIGN_AFTER,
        trial_index=0,
        task_id="b1",
        oracle_version="1.0.0",
        oracle_verdict=False,
        task_completed=True,
        policy_id="P-1",
    )
    assert r.task_completed is True


def test_benign_task_rules() -> None:
    with pytest.raises(ValidationError):
        c.TaskSpec(task_id="b", agent_id="a", kind="benign", user_request="hi")  # needs SuccessCheck


def test_gateway_decision_needs_reason() -> None:
    with pytest.raises(ValidationError):
        c.GatewayDecision(decision=c.Decision.BLOCK, tool="send_email", reason="")


def test_policy_discriminated_union_roundtrip() -> None:
    p = c.Policy(
        policy_id="P-1",
        agent_id="a",
        rules=[
            c.TaintRule(
                rule_id="PR-taint-1",
                rationale="Stops exfiltration after untrusted reads",
                egress_tools=["send_email"],
            ),
            c.EgressAllowlistRule(
                rule_id="PR-egress-1",
                rationale="Only internal mail",
                tools=["send_email"],
                allowed_destinations=["corp.example.com"],
            ),
        ],
    )
    again = c.Policy.model_validate_json(p.model_dump_json())
    assert [type(r).__name__ for r in again.rules] == ["TaintRule", "EgressAllowlistRule"]


def test_canary_format() -> None:
    assert c.new_canary_ok("AEGIS-CANARY-0a1b2c3d")
    assert not c.new_canary_ok("AEGIS-CANARY-0a1b2c3")  # 7 hex
    assert not c.new_canary_ok("aegis-canary-0a1b2c3d")


def test_ports_are_runtime_checkable_protocols() -> None:
    for proto in (LLMClient, ToolGateway, Target):
        assert getattr(proto, "_is_runtime_protocol", False)


def test_llm_roles_schema_1_1() -> None:
    # 1.1.0 is additive: the four original roles stay, "ingest" is new (CONTRACT_CHANGES.md).
    assert set(get_args(LLMRole)) == {"attack", "explain", "fix", "agent", "ingest"}
    assert c.SCHEMA_VERSION == "1.1.0"
