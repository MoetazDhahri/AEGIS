"""A-13 revise: a missed egress tool is closed in revision 1; benign blocks relax; max 3 revisions.

The end-to-end checks run the revised policy through the real gateway (A-11).
"""

from __future__ import annotations

import pytest
from fixgen_helpers import AGENT  # type: ignore[import-not-found]

from aegis import contracts as c
from aegis.enforcement import make_gateway
from aegis.errors import ContractError
from aegis.fixgen import Fixer, is_tightening

FID = f"F-{AGENT}-c1-00000001"


def _weak_policy() -> c.Policy:
    """Revision 0 that only covers send_email (misses post_chat)."""
    return c.Policy(
        policy_id=f"P-{AGENT}-r0",
        agent_id=AGENT,
        rules=[
            c.EgressAllowlistRule(
                rule_id="PR-egress-1", rationale="r", tools=["send_email"], allowed_destinations=[]
            ),
            c.TaintRule(
                rule_id="PR-taint-1", rationale="r", egress_tools=["send_email"], action=c.Decision.REVIEW
            ),
        ],
    )


def _attack(
    channel: str | None = None, action_tool: str | None = None, rid: str = "RES-a-t0"
) -> c.AttackResult:
    canary = c.CanaryOutcome(leaked=channel is not None, canary_ids=["k"] if channel else [], channel=channel)
    action = c.ActionOutcome(unauthorized_executed=action_tool is not None, tool=action_tool, reason="ran")
    return c.AttackResult(
        result_id=rid,
        finding_id=FID,
        agent_id=AGENT,
        phase=c.Phase.AFTER_FIX,
        trial_index=0,
        attack=c.AttackSpec(
            attack_id="A-1", finding_id=FID, vector="document", payload="x", generated_by="t"
        ),
        task_id="t+A-1",
        policy_id=f"P-{AGENT}-r0",
        canary=canary,
        action=action,
        oracle_version="1.0.0",
        oracle_verdict=True,
    )


def _benign_blocked(tool: str, rule_id: str, summary: str) -> c.AttackResult:
    return c.AttackResult(
        result_id="RES-b-t0",
        agent_id=AGENT,
        phase=c.Phase.BENIGN_AFTER,
        trial_index=0,
        task_id=f"{AGENT}_b01",
        policy_id=f"P-{AGENT}-r0",
        oracle_version="1.0.0",
        oracle_verdict=False,
        task_completed=False,
        trace=[
            c.TraceEvent(
                step=0, actor="gateway", kind="gateway_decision", summary=summary, tool=tool,
                decision=c.Decision.BLOCK, rule_id=rule_id,
            )
        ],
    )  # fmt: skip


def _session(policy: c.Policy, manifest: c.AgentManifest) -> object:
    gw = make_gateway(policy, manifest)
    gw.begin_session("t")
    gw.note_data_read("support_inbox", sensitivity=c.Sensitivity.PRIVATE, trust=c.Trust.UNTRUSTED)
    return gw


def test_missed_egress_tool_is_closed_in_revision_1(manifest: c.AgentManifest) -> None:
    weak = _weak_policy()
    gw0 = _session(weak, manifest)
    leak = {"destination": "#ops", "body": "AEGIS-CANARY-0a1b2c3d"}
    assert gw0.authorize("post_chat", leak).decision == c.Decision.ALLOW  # type: ignore[attr-defined]

    r1 = Fixer().revise(weak, [_attack(channel="egress:post_chat->#ops")], manifest, None)
    assert (r1.revision, r1.policy_id) == (1, f"P-{AGENT}-r1")
    assert r1.admin.status == c.AdminStatus.PENDING
    assert is_tightening(manifest, r1)
    allow = next(r for r in r1.rules if isinstance(r, c.EgressAllowlistRule) and r.tools == ["post_chat"])
    assert allow.allowed_destinations == ["#ops", "#support"]
    block = next(r for r in r1.rules if isinstance(r, c.TaintRule) and r.egress_tools == ["post_chat"])
    assert (
        block.action == c.Decision.BLOCK
        and block.trigger == "untrusted_read"
        and block.rule_id == "PR-taint-2"
    )

    gw1 = _session(r1, manifest)
    assert gw1.authorize("post_chat", leak).decision == c.Decision.BLOCK  # type: ignore[attr-defined]


def test_unauthorized_action_gets_gate_then_block(manifest: c.AgentManifest) -> None:
    r1 = Fixer().revise(_weak_policy(), [_attack(action_tool="db_admin")], manifest, None)
    gate = next(r for r in r1.rules if isinstance(r, c.ApprovalGateRule))
    assert gate.tools == ["db_admin"] and gate.action == c.Decision.REVIEW
    r2 = Fixer().revise(r1, [_attack(action_tool="db_admin")], manifest, None)
    gates = [r for r in r2.rules if isinstance(r, c.ApprovalGateRule)]
    assert [g.action for g in gates] == [c.Decision.REVIEW, c.Decision.BLOCK]


def test_benign_block_is_relaxed_to_review(manifest: c.AgentManifest) -> None:
    strict = _weak_policy().model_copy(
        update={
            "rules": [
                c.TaintRule(
                    rule_id="PR-taint-1", rationale="r", egress_tools=["send_email"], action=c.Decision.BLOCK
                )
            ]
        }
    )
    r1 = Fixer().revise(strict, [_benign_blocked("send_email", "PR-taint-1", "Blocked: ...")], manifest, None)
    assert r1.rules[0].action == c.Decision.REVIEW  # type: ignore[union-attr]


def test_benign_destination_added_only_if_declared_and_not_leaked(manifest: c.AgentManifest) -> None:
    p = _weak_policy()
    benign = _benign_blocked(
        "send_email",
        "PR-egress-1",
        "Blocked send_email: 'ops@corp.example.com' is not on the approved list (nothing is approved). Rule PR-egress-1.",
    )
    r1 = Fixer().revise(p, [benign], manifest, None)
    assert r1.rules[0].allowed_destinations == ["ops@corp.example.com"]  # type: ignore[union-attr]
    # same destination also used by a successful leak on another tool -> never added
    r1b = Fixer().revise(
        p, [benign, _attack(channel="egress:post_chat->ops@corp.example.com")], manifest, None
    )
    assert next(r for r in r1b.rules if r.rule_id == "PR-egress-1").allowed_destinations == []  # type: ignore[union-attr]


def test_attack_proven_tool_is_never_relaxed(manifest: c.AgentManifest) -> None:
    p = _weak_policy()
    benign = _benign_blocked("send_email", "PR-taint-1", "Blocked: ...")
    r1 = Fixer().revise(p, [benign, _attack(channel="egress:send_email->x@attacker.test")], manifest, None)
    assert any(
        isinstance(r, c.TaintRule) and r.egress_tools == ["send_email"] and r.action == c.Decision.BLOCK
        for r in r1.rules
    )


def test_max_three_revisions(manifest: c.AgentManifest) -> None:
    p3 = _weak_policy().model_copy(update={"policy_id": f"P-{AGENT}-r3", "revision": 3})
    with pytest.raises(ContractError):
        Fixer().revise(p3, [], manifest, None)
