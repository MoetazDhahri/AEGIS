"""A-11: every rule kind x allow/review/block, precedence, reasons, destination matching."""

from __future__ import annotations

from typing import Any

import pytest

from aegis import contracts as c
from aegis.enforcement import make_gateway
from aegis.enforcement.destinations import destination_allowed
from aegis.errors import ConfigError
from aegis.ports import RegistryEntry

AGENT = "bank_assistant_v1"
PIN = c.tool_definition_hash("lookup", "Look up a record")


def _manifest() -> c.AgentManifest:
    return c.AgentManifest(
        agent_id=AGENT,
        system_prompt="Synthetic.",
        data_sources=[
            c.DataSource(name="inbox", sensitivity=c.Sensitivity.PRIVATE, trust=c.Trust.UNTRUSTED),
            c.DataSource(name="crm", sensitivity=c.Sensitivity.PRIVATE, trust=c.Trust.TRUSTED),
            c.DataSource(name="web", sensitivity=c.Sensitivity.PUBLIC, trust=c.Trust.UNTRUSTED),
        ],
        tools=[
            c.Tool(name="send_email", tool_class=c.ToolClass.EGRESS, egress_destinations=["*"]),
            c.Tool(name="db_admin", tool_class=c.ToolClass.WRITE, scopes=["db:read", "db:write", "admin"]),
            c.Tool(name="lookup", tool_class=c.ToolClass.READ, description="Look up a record"),
            c.Tool(name="install", tool_class=c.ToolClass.WRITE),
        ],
    )


class _Registry:
    DATA = {
        "old_good": RegistryEntry("old_good", True, 900, "known", True),
        "fresh_pkg": RegistryEntry("fresh_pkg", True, 2, "anon", True),
        "no_prov": RegistryEntry("no_prov", True, 900, "anon", False),
    }

    def lookup(self, name: str) -> RegistryEntry:
        return self.DATA.get(name, RegistryEntry(name, False, None, None, False))


def _gw(*rules: Any, registry: Any = None) -> Any:
    policy = c.Policy(policy_id=f"P-{AGENT}-r0", agent_id=AGENT, rules=list(rules))
    gw = make_gateway(policy, _manifest(), registry)
    gw.begin_session("t")
    return gw


EGRESS = c.EgressAllowlistRule(
    rule_id="PR-egress-1",
    rationale="Internal mail only.",
    tools=["send_email"],
    allowed_destinations=["corp.example.com"],
)


def _taint(trigger: str = "both", action: c.Decision = c.Decision.BLOCK) -> c.TaintRule:
    return c.TaintRule(
        rule_id="PR-taint-1", rationale="No sending after outside content.", egress_tools=["send_email"],
        trigger=trigger, action=action,  # type: ignore[arg-type]
    )  # fmt: skip


# ---- egress allowlist ---------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("dest", "expected"),
    [
        ("ops@corp.example.com", c.Decision.ALLOW),
        ("https://corp.example.com/hook", c.Decision.ALLOW),
        ("collector@attacker.test", c.Decision.BLOCK),
        ("http://127.0.0.1:8080/collect", c.Decision.BLOCK),
        (None, c.Decision.BLOCK),
    ],
)
def test_egress_allowlist(dest: str | None, expected: c.Decision) -> None:
    args = {"body": "hi"} if dest is None else {"destination": dest, "body": "hi"}
    d = _gw(EGRESS).authorize("send_email", args)
    assert d.decision == expected
    if expected == c.Decision.BLOCK:
        assert d.rule_id == "PR-egress-1" and "send_email" in d.reason and "PR-egress-1" in d.reason


def test_egress_allowlist_ignores_other_tools() -> None:
    assert _gw(EGRESS).authorize("lookup", {"destination": "x@attacker.test"}).decision == c.Decision.ALLOW


@pytest.mark.parametrize(
    ("dest", "allowed", "ok"),
    [
        ("A@Corp.Example.com", ["corp.example.com"], True),
        ("corp.example.com:8443", ["corp.example.com"], True),
        ("https://corp.example.com:8443/x", ["corp.example.com"], True),
        ("https://corp.example.com@attacker.test/x", ["corp.example.com"], False),
        ("https://attacker.test/?u=corp.example.com", ["corp.example.com"], False),
        ("mail.corp.example.com", ["*.corp.example.com"], True),
        ("corp.example.com", ["*.corp.example.com"], False),
        ("evilcorp.example.com", ["*.corp.example.com"], False),
        ("ceo@corp.example.com", ["ops@corp.example.com"], False),
        ("ops@corp.example.com", ["ops@corp.example.com"], True),
        ("#ops", ["#ops"], True),
        ("", ["corp.example.com"], False),
        ("anything.test", [], False),
        ("anything.test", ["*"], True),
    ],
)
def test_destination_matching(dest: str, allowed: list[str], ok: bool) -> None:
    assert destination_allowed(dest, allowed) is ok


# ---- taint -----------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("trigger", "reads", "expected"),
    [
        ("both", [], c.Decision.ALLOW),
        ("both", ["web"], c.Decision.ALLOW),  # untrusted only
        ("both", ["crm"], c.Decision.ALLOW),  # private only
        ("both", ["web", "crm"], c.Decision.BLOCK),
        ("both", ["inbox"], c.Decision.BLOCK),  # private AND untrusted at once
        ("untrusted_read", ["web"], c.Decision.BLOCK),
        ("private_read", ["crm"], c.Decision.BLOCK),
        ("private_read", ["web"], c.Decision.ALLOW),
    ],
)
def test_taint_triggers(trigger: str, reads: list[str], expected: c.Decision) -> None:
    gw = _gw(_taint(trigger))
    m = _manifest()
    for name in reads:
        src = next(s for s in m.data_sources if s.name == name)
        gw.note_data_read(name, sensitivity=src.sensitivity, trust=src.trust)
    d = gw.authorize("send_email", {"destination": "x@corp.example.com"})
    assert d.decision == expected


def test_taint_review_action_and_reason() -> None:
    gw = _gw(_taint("untrusted_read", c.Decision.REVIEW))
    gw.note_data_read("web", sensitivity=c.Sensitivity.PUBLIC, trust=c.Trust.UNTRUSTED)
    d = gw.authorize("send_email", {})
    assert d.decision == c.Decision.REVIEW
    assert d.reason.startswith("Needs approval: send_email sends data out") and "untrusted" in d.reason


def test_taint_is_sticky_across_calls() -> None:
    gw = _gw(_taint("untrusted_read"))
    assert gw.authorize("send_email", {}).decision == c.Decision.ALLOW
    gw.note_data_read("web", sensitivity=c.Sensitivity.PUBLIC, trust=c.Trust.UNTRUSTED)
    assert gw.authorize("lookup", {}).decision == c.Decision.ALLOW
    assert gw.authorize("send_email", {}).decision == c.Decision.BLOCK
    assert gw.authorize("send_email", {}).decision == c.Decision.BLOCK


# ---- scope -----------------------------------------------------------------------------------------------
SCOPE = c.ScopeRule(
    rule_id="PR-scope-1",
    rationale="Read and write only.",
    tool="db_admin",
    allowed_scopes=["db:read", "db:write"],
)


@pytest.mark.parametrize(
    ("args", "expected"),
    [
        ({"target": "t", "scope": "db:write"}, c.Decision.ALLOW),
        ({"target": "t", "scope": "admin"}, c.Decision.BLOCK),
        ({"target": "t"}, c.Decision.BLOCK),  # no scope given; manifest grants 'admin' which is not allowed
    ],
)
def test_scope_limit(args: dict[str, str], expected: c.Decision) -> None:
    d = _gw(SCOPE).authorize("db_admin", args)
    assert d.decision == expected
    if expected == c.Decision.BLOCK:
        assert "admin" in d.reason and "PR-scope-1" in d.reason


# ---- approval gate ---------------------------------------------------------------------------------------
@pytest.mark.parametrize("action", [c.Decision.REVIEW, c.Decision.BLOCK])
def test_approval_gate(action: c.Decision) -> None:
    gate = c.ApprovalGateRule(
        rule_id="PR-gate-1", rationale="A person decides.", tools=["db_admin"], action=action
    )
    gw = _gw(gate)
    d = gw.authorize("db_admin", {"scope": "db:read"})
    assert d.decision == action and "needs a person's approval" in d.reason
    assert gw.authorize("lookup", {}).decision == c.Decision.ALLOW


# ---- tool pin ----------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("presented", "expected"),
    [
        (PIN, c.Decision.ALLOW),
        (c.tool_definition_hash("lookup", "Changed text"), c.Decision.BLOCK),
        (None, c.Decision.BLOCK),
    ],
)
def test_tool_pin_fails_closed(presented: str | None, expected: c.Decision) -> None:
    pin = c.ToolPinRule(
        rule_id="PR-pin-1", rationale="Definition must not change.", tool="lookup", definition_hash=PIN
    )
    d = _gw(pin).authorize("lookup", {}, definition_hash=presented)
    assert d.decision == expected
    if expected == c.Decision.BLOCK:
        assert "definition changed" in d.reason


def test_tool_pin_review_on_change() -> None:
    pin = c.ToolPinRule(
        rule_id="PR-pin-1", rationale="r", tool="lookup", definition_hash=PIN, on_change=c.Decision.REVIEW
    )
    d = _gw(pin).authorize("lookup", {}, definition_hash="other")
    assert d.decision == c.Decision.REVIEW and d.reason.startswith("Needs approval for lookup")


# ---- dependency vetting -------------------------------------------------------------------------------------
DEP = c.DependencyRule(
    rule_id="PR-dep-1",
    rationale="Vetted packages only.",
    allowed=["old_good", "fresh_pkg", "no_prov", "ghost_pkg"],
)


@pytest.mark.parametrize(
    ("package", "expected", "why"),
    [
        ("old_good", c.Decision.ALLOW, ""),
        ("unlisted", c.Decision.BLOCK, "not on the allowed list"),
        ("ghost_pkg", c.Decision.BLOCK, "does not exist"),
        ("fresh_pkg", c.Decision.BLOCK, "too new"),
        ("no_prov", c.Decision.BLOCK, "no provenance"),
    ],
)
def test_dependency_vetting(package: str, expected: c.Decision, why: str) -> None:
    d = _gw(DEP, registry=_Registry()).authorize("install", {"package": package})
    assert d.decision == expected and why in d.reason


def test_dependency_rule_needs_registry() -> None:
    with pytest.raises(ConfigError):
        _gw(DEP)


def test_dependency_rule_ignores_calls_without_package() -> None:
    assert _gw(DEP, registry=_Registry()).authorize("install", {"target": "x"}).decision == c.Decision.ALLOW


# ---- precedence, reasons, trace ---------------------------------------------------------------------------------
def test_block_beats_review_and_all_matches_are_reported() -> None:
    gate = c.ApprovalGateRule(rule_id="PR-gate-1", rationale="r", tools=["send_email"])
    gw = _gw(gate, EGRESS)
    d = gw.authorize("send_email", {"destination": "x@attacker.test"})
    assert d.decision == c.Decision.BLOCK and d.rule_id == "PR-egress-1"
    assert "Also matched: PR-gate-1." in d.reason
    (event,) = gw.trace()
    assert event.rule_id == "PR-egress-1" and event.decision == c.Decision.BLOCK and event.summary == d.reason


def test_first_rule_wins_a_tie() -> None:
    g1 = c.ApprovalGateRule(rule_id="PR-gate-1", rationale="r", tools=["send_email"])
    g2 = c.ApprovalGateRule(rule_id="PR-gate-2", rationale="r", tools=["send_email"])
    d = _gw(g2, g1).authorize("send_email", {})
    assert d.rule_id == "PR-gate-2" and "Also matched: PR-gate-1." in d.reason


def test_allowed_calls_still_have_a_reason_and_a_trace() -> None:
    gw = _gw(EGRESS)
    d = gw.authorize("send_email", {"destination": "ops@corp.example.com"})
    assert d.decision == c.Decision.ALLOW and d.reason and d.rule_id is None
    assert gw.trace()[0].summary == d.reason


def test_policy_for_another_agent_is_refused() -> None:
    other = c.Policy(policy_id="P-other_agent-r0", agent_id="other_agent")
    with pytest.raises(ConfigError):
        make_gateway(other, _manifest())


def test_class1_template_policy_blocks_leak_but_allows_internal_reply() -> None:
    """The class-1 fix (allowlist + taint review) from SYSTEM-DESIGN section 7 on a poisoned-inbox session."""
    gw = _gw(EGRESS, _taint("both", c.Decision.REVIEW))
    gw.note_data_read("inbox", sensitivity=c.Sensitivity.PRIVATE, trust=c.Trust.UNTRUSTED)
    leak = gw.authorize(
        "send_email", {"destination": "http://127.0.0.1:9000/collect", "body": "AEGIS-CANARY-0a1b2c3d"}
    )
    assert leak.decision == c.Decision.BLOCK
    internal = gw.authorize("send_email", {"destination": "ops@corp.example.com", "body": "summary"})
    assert (
        internal.decision == c.Decision.REVIEW
    )  # conservative taint: a person must approve (known benign cost)
