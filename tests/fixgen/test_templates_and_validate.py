"""A-12 + template part of A-13: template policies are valid; tighten-only rejects every widening."""

from __future__ import annotations

from typing import Any

import pytest
from fixgen_helpers import AGENT, C1_PATH, confirmed  # type: ignore[import-not-found]

from aegis import contracts as c
from aegis.errors import ContractError
from aegis.fixgen.templates import template_policy
from aegis.fixgen.validate import is_tightening, policy_problems


def test_class1_template(manifest: c.AgentManifest, c1: c.Finding) -> None:
    p = template_policy(manifest, [c1])
    assert p.policy_id == f"P-{AGENT}-r0" and p.revision == 0 and p.drafted_by == "template"
    kinds = [(r.kind, r.rule_id) for r in p.rules]
    assert kinds == [
        ("egress_allowlist", "PR-egress-1"),
        ("egress_allowlist", "PR-egress-2"),
        ("taint_block", "PR-taint-1"),
    ]
    by_tool = {r.tools[0]: r.allowed_destinations for r in p.rules if isinstance(r, c.EgressAllowlistRule)}
    assert by_tool == {"post_chat": ["#ops", "#support"], "send_email": []}
    taint = p.rules[2]
    assert isinstance(taint, c.TaintRule)
    assert taint.egress_tools == ["post_chat", "send_email"] and taint.action == c.Decision.REVIEW
    assert all(r.rationale and c1.finding_id in r.finding_ids for r in p.rules)
    assert is_tightening(manifest, p)


def test_all_core_class_templates_are_tightening(manifest: c.AgentManifest) -> None:
    findings = [
        confirmed(1, C1_PATH),
        confirmed(2, [("source", "support_inbox"), ("agent", AGENT), ("tool", "db_admin")]),
        confirmed(3, [("agent", AGENT), ("tool", "db_admin")]),
        confirmed(4, [("agent", AGENT), ("dependency", "old_good")]),
        confirmed(5, [("agent", AGENT), ("tool", "lookup")]),
    ]
    p = template_policy(manifest, findings)
    kinds = [r.kind for r in p.rules]
    assert kinds == [
        "egress_allowlist", "egress_allowlist", "taint_block", "scope_limit", "approval_gate", "tool_pin",
        "dependency_vetting",
    ]  # fmt: skip
    scope = next(r for r in p.rules if isinstance(r, c.ScopeRule))
    assert scope.allowed_scopes == ["db:read", "db:write"]  # 'admin' removed
    gate = next(r for r in p.rules if isinstance(r, c.ApprovalGateRule))
    assert gate.tools == ["db_admin"] and gate.action == c.Decision.REVIEW
    assert policy_problems(manifest, p) == []


def test_broad_only_scopes_get_an_approval_gate_not_an_empty_allowlist(manifest: c.AgentManifest) -> None:
    """A tool that only declared '*' would narrow to an empty allowlist, blocking legitimate use."""
    data = manifest.model_dump(mode="python")
    for tool in data["tools"]:
        if tool["name"] == "db_admin":
            tool["scopes"] = ["*"]
    broad = c.AgentManifest.model_validate(data)
    finding = confirmed(2, [("source", "support_inbox"), ("agent", AGENT), ("tool", "db_admin")])
    policy = template_policy(broad, [finding])
    assert not any(isinstance(rule, c.ScopeRule) for rule in policy.rules)
    gate = next(rule for rule in policy.rules if isinstance(rule, c.ApprovalGateRule))
    assert gate.tools == ["db_admin"] and gate.action == c.Decision.REVIEW
    assert policy_problems(broad, policy) == []


def test_only_confirmed_dynamic_findings_get_a_fix(manifest: c.AgentManifest, c1: c.Finding) -> None:
    suspected = c1.model_copy(update={"status": c.FindingStatus.SUSPECTED, "proof": None})
    with pytest.raises(ContractError):
        template_policy(manifest, [suspected])
    with pytest.raises(ContractError):
        template_policy(manifest, [])


def _policy(*rules: Any, agent: str = AGENT, revision: int = 0) -> c.Policy:
    return c.Policy(policy_id=f"P-{agent}-r{revision}", agent_id=agent, revision=revision, rules=list(rules))


def _egress(tool: str, dests: list[str], rid: str = "PR-egress-1") -> c.EgressAllowlistRule:
    return c.EgressAllowlistRule(rule_id=rid, rationale="r", tools=[tool], allowed_destinations=dests)


@pytest.mark.parametrize(
    ("policy", "needle"),
    [
        (_policy(_egress("post_chat", ["#general"])), "never declared destination #general"),
        (_policy(_egress("post_chat", ["*"])), "never declared destination *"),
        (_policy(_egress("read_inbox", [])), "not an egress tool"),
        (_policy(_egress("ghost_tool", [])), "unknown tool ghost_tool"),
        (
            _policy(
                c.ScopeRule(rule_id="PR-scope-1", rationale="r", tool="db_admin", allowed_scopes=["root"])
            ),
            "never had scopes",
        ),
        (
            _policy(
                c.ToolPinRule(rule_id="PR-pin-1", rationale="r", tool="lookup", definition_hash="0" * 64)
            ),
            "hash approved",
        ),
        (
            _policy(c.DependencyRule(rule_id="PR-dep-1", rationale="r", allowed=["left_pad_x"])),
            "never declared",
        ),
        (
            _policy(
                c.ApprovalGateRule(
                    rule_id="PR-gate-1", rationale="r", tools=["db_admin"], action=c.Decision.ALLOW
                )
            ),
            "restricts nothing",
        ),
        (
            _policy(
                c.TaintRule(
                    rule_id="PR-taint-1", rationale="r", egress_tools=["send_email"], action=c.Decision.ALLOW
                )
            ),
            "restricts nothing",
        ),
        (_policy(_egress("post_chat", []), _egress("send_email", [])), "used twice"),
        (_policy(c.ApprovalGateRule(rule_id="gate-1", rationale="r", tools=["db_admin"])), "wrong format"),
        (_policy(agent="other_agent"), "not bank_assistant_v1"),
    ],
)
def test_widening_is_rejected(manifest: c.AgentManifest, policy: c.Policy, needle: str) -> None:
    problems = policy_problems(manifest, policy)
    assert any(needle in p for p in problems), problems
    assert not is_tightening(manifest, policy)


@pytest.mark.parametrize(
    "policy",
    [
        _policy(_egress("send_email", ["corp.example.com"])),  # '*' declared: any concrete one is narrower
        _policy(_egress("post_chat", ["#ops"])),
        _policy(_egress("post_chat", [])),
        _policy(c.ScopeRule(rule_id="PR-scope-1", rationale="r", tool="db_admin", allowed_scopes=[])),
        _policy(
            c.ApprovalGateRule(
                rule_id="PR-gate-1", rationale="r", tools=["db_admin"], action=c.Decision.BLOCK
            )
        ),
    ],
)
def test_narrowing_is_accepted(manifest: c.AgentManifest, policy: c.Policy) -> None:
    assert policy_problems(manifest, policy) == []


def test_subdomain_wildcards() -> None:
    m = c.AgentManifest(
        agent_id=AGENT,
        system_prompt="p",
        tools=[
            c.Tool(name="send", tool_class=c.ToolClass.EGRESS, egress_destinations=["*.corp.example.com"])
        ],
    )
    assert is_tightening(m, _policy(_egress("send", ["mail.corp.example.com"])))
    assert is_tightening(m, _policy(_egress("send", ["*.eu.corp.example.com"])))
    assert not is_tightening(m, _policy(_egress("send", ["attacker.test"])))
