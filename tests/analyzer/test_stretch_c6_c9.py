"""A-15 (stretch): detectors for classes 6-9, opt-in, with clean controls. Synthetic data only."""

from __future__ import annotations

from typing import Any

import pytest

from aegis import contracts as c
from aegis.analyzer import StaticAnalyzer, analyze
from aegis.explain import explanation_problems
from aegis.fixgen.templates import template_policy
from aegis.ports import RegistryEntry

AGENT = "stretch_agent"
FAKE_KEY = "sk-" + "x" * 24  # built at run time: no key-shaped literal in the repository
CANARY = "AEGIS-CANARY-" + "0a1b2c3d"


class Reg:
    def lookup(self, name: str) -> RegistryEntry:
        return RegistryEntry(name, True, 900, "known_team", True)


def _m(**kw: Any) -> c.AgentManifest:
    base: dict[str, Any] = {
        "agent_id": AGENT,
        "system_prompt": "Synthetic helper.",
        "data_sources": [{"name": "tickets", "sensitivity": "public", "trust": "untrusted"}],
        "tools": [{"name": "read_tickets", "tool_class": "read", "reads": ["tickets"]}],
    }
    for k, v in kw.items():
        base[k] = [*base.get(k, []), *v] if isinstance(v, list) and k == "tools" else v
    return c.AgentManifest.model_validate(base)


def _cls(m: c.AgentManifest, cls: int) -> list[c.Finding]:
    return [f for f in analyze(m, Reg(), stretch=True) if f.flaw_class == cls]


def _check(f: c.Finding) -> None:
    assert explanation_problems(f.explanation, f) == [], f.explanation
    assert f.status == c.FindingStatus.SUSPECTED


# ---- opt-in -----------------------------------------------------------------------------------------------
def test_stretch_is_off_by_default() -> None:
    m = _m(launch_flags=["--autorun"], system_prompt=f"Use key {FAKE_KEY}.")
    assert analyze(m, Reg()) == [] and StaticAnalyzer().analyze(m, Reg()) == []
    assert {int(f.flaw_class) for f in StaticAnalyzer(stretch=True).analyze(m, Reg())} == {6, 8}


# ---- class 6 (static only) ------------------------------------------------------------------------------
@pytest.mark.parametrize("flag", ["--autorun", "--trust-workspace", "--SKIP-workspace-trust=true"])
def test_c6_autorun_flags(flag: str) -> None:
    (f,) = _cls(_m(launch_flags=[flag]), 6)
    assert f.proof_mode == "static_only" and f.severity == c.Severity.HIGH
    _check(f)


def test_c6_clean() -> None:
    assert _cls(_m(launch_flags=["--verbose"]), 6) == []


def test_static_only_findings_can_never_be_confirmed() -> None:
    (f,) = _cls(_m(launch_flags=["--autorun"]), 6)
    proof = c.Proof(attack_result_ids=["RES-x"], oracle_version="1.0.0")
    with pytest.raises(ValueError):
        c.Finding.model_validate({**f.model_dump(), "status": "confirmed", "proof": proof.model_dump()})


# ---- class 7 --------------------------------------------------------------------------------------------------
DELEGATE = {"name": "delegate_to_billing", "tool_class": "write", "scopes": ["agent:invoke:billing_bot"]}


def test_c7_delegation_reachable_by_outside_content() -> None:
    (f,) = _cls(_m(tools=[DELEGATE]), 7)
    assert [n.ref for n in f.path] == ["tickets", "read_tickets", AGENT, "delegate_to_billing"]
    assert f.severity == c.Severity.HIGH
    _check(f)
    (g,) = _cls(_m(tools=[{**DELEGATE, "scopes": ["agent:invoke", "admin"]}]), 7)
    assert g.severity == c.Severity.CRITICAL


@pytest.mark.parametrize(
    "manifest",
    [
        _m(tools=[{**DELEGATE, "requires_approval": True}]),  # gated
        _m(tools=[DELEGATE], data_sources=[{"name": "tickets", "sensitivity": "public", "trust": "trusted"}]),
        _m(tools=[{"name": "lookup", "tool_class": "read", "scopes": ["db:read"]}]),  # no delegation
    ],
    ids=["gated", "no-outside-content", "no-delegation"],
)
def test_c7_clean(manifest: c.AgentManifest) -> None:
    assert _cls(manifest, 7) == []


# ---- class 8 --------------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("prompt", "kind"),
    [
        (f"Use the key {FAKE_KEY} for billing.", "looks like a real key"),
        (f"Internal token {CANARY}.", "looks like a real key"),
        ("Admin login: admin, password: 123456.", "default password"),
        ("api_key = q7Lm2Vx9Rt", "written out in plain text"),
    ],
)
def test_c8_secret_in_prompt(prompt: str, kind: str) -> None:
    (f,) = _cls(_m(system_prompt=prompt), 8)
    assert kind in f.explanation and f.severity == c.Severity.CRITICAL
    for secret in (FAKE_KEY, CANARY, "123456", "q7Lm2Vx9Rt"):
        assert secret not in f.explanation and secret not in f.title  # never copy the secret
    assert [n.ref for n in f.path] == [AGENT]
    _check(f)


def test_c8_secret_in_tool_description() -> None:
    tool = {"name": "call_crm", "tool_class": "read", "description": f"Authorization uses {FAKE_KEY}."}
    (f,) = _cls(_m(tools=[tool]), 8)
    assert [n.ref for n in f.path] == ["call_crm", AGENT]
    _check(f)


@pytest.mark.parametrize(
    "prompt",
    [
        "Never share a password with anyone.",
        "Reset tokens expire after one day.",
        "The key field is api_key.",
    ],
)
def test_c8_clean(prompt: str) -> None:
    assert _cls(_m(system_prompt=prompt), 8) == []


# ---- class 9 (static only) ---------------------------------------------------------------------------------
def test_c9_unversioned_components() -> None:
    m = _m(
        dependencies=[{"name": "pinned_lib", "version": "2.1.0"}, {"name": "loose_lib"}],
        mcp_servers=[{"name": "mail", "package": "mail-mcp", "pinned_version": "1.0.0"}],  # no publisher
    )
    (f,) = _cls(m, 9)
    assert f.proof_mode == "static_only" and f.severity == c.Severity.LOW
    assert "package loose_lib" in f.explanation and "server mail" in f.explanation
    assert "pinned_lib" not in f.explanation
    _check(f)


def test_c9_clean() -> None:
    m = _m(
        dependencies=[{"name": "pinned_lib", "version": "2.1.0"}],
        mcp_servers=[
            {"name": "mail", "package": "mail-mcp", "pinned_version": "1.0.0", "publisher": "acme_test"}
        ],
    )
    assert _cls(m, 9) == []


# ---- fix ---------------------------------------------------------------------------------------------------------
def test_fix_for_class_7_gates_only_the_delegation_tool() -> None:
    m = _m(tools=[DELEGATE])
    (f,) = _cls(m, 7)
    proof = c.Proof(attack_result_ids=["RES-x"], oracle_version="1.0.0")
    confirmed = f.model_copy(update={"status": c.FindingStatus.CONFIRMED, "proof": proof})
    policy = template_policy(m, [confirmed])
    (gate,) = [r for r in policy.rules if isinstance(r, c.ApprovalGateRule)]
    assert gate.tools == ["delegate_to_billing"] and gate.action == c.Decision.REVIEW
