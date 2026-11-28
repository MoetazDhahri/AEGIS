"""A-10: LLM explanations are validated; bad text falls back to the template. (Lives here because
tests/explain/ is not in role A's ownership list yet: see DECISIONS REQ-001.)"""

from __future__ import annotations

from pathlib import Path

import pytest

from aegis import contracts as c
from aegis.analyzer import analyze, load_manifest
from aegis.errors import AegisError, LLMBudgetExceededError, LLMReplayMissError, LLMUnavailableError
from aegis.explain import explain, explain_all, explanation_problems
from aegis.ports import LLMResponse, RegistryEntry

FIXTURES = Path(__file__).parent / "fixtures"


class _Reg:
    def lookup(self, name: str) -> RegistryEntry:
        return RegistryEntry(name, False, None, None, False)


class Scripted:
    def __init__(self, *replies: str | AegisError) -> None:
        self.replies = list(replies)
        self.calls: list[dict[str, object]] = []

    def complete(
        self, *, role: str, system: str, prompt: str, temperature: float = 0.0, seed: int | None = None
    ) -> LLMResponse:
        self.calls.append({"role": role, "prompt": prompt, "seed": seed})
        r = self.replies.pop(0)
        if isinstance(r, AegisError):
            raise r
        return LLMResponse(text=r, model="fake:scripted")


@pytest.fixture
def bank() -> c.AgentManifest:
    return load_manifest(FIXTURES / "bank_assistant_v1.yaml")


@pytest.fixture
def finding(bank: c.AgentManifest) -> c.Finding:
    (f,) = analyze(bank, _Reg())
    return f


GOOD = (
    "Emails in support_inbox can be written by anyone. The agent bank_assistant_v1 reads them with "
    "read_inbox and can also look up customer details. It can send mail with send_email to any address. "
    "A hidden instruction in an email could make it mail customer details to a stranger."
)


def test_good_text_is_accepted(finding: c.Finding, bank: c.AgentManifest) -> None:
    llm = Scripted(GOOD)
    out = explain(finding, bank, llm)
    assert out.explanation == GOOD and out.explanation_source == "llm"
    assert out.status == c.FindingStatus.SUSPECTED and out.finding_id == finding.finding_id
    call = llm.calls[0]
    assert call["role"] == "explain"
    prompt = str(call["prompt"])
    assert all(n.ref in prompt for n in finding.path)
    assert "AEGIS-CANARY" not in prompt and finding.explanation not in prompt


@pytest.mark.parametrize(
    ("bad", "needle"),
    [
        (GOOD.replace("read_inbox", "a reader"), "does not name read_inbox"),
        (GOOD + " This flaw is confirmed.", "overclaims (confirmed)"),
        (GOOD + " After the fix the agent is safe.", "overclaims (safe)"),
        (GOOD + " Nothing is secure here.", "overclaims (secure)"),
        (GOOD + " See https://example.com/doc.", "contains a URL"),
        (GOOD + " ```code```", "contains a code block"),
        (GOOD + " This is classic data exfiltration.", "uses jargon (exfiltrat)"),
        (GOOD + " word" * 120, "too long"),
        ("   ", "empty"),
    ],
)
def test_validator_rejects(finding: c.Finding, bad: str, needle: str) -> None:
    assert any(needle in p for p in explanation_problems(bad, finding))


def test_node_names_do_not_trip_jargon_check(finding: c.Finding) -> None:
    f = finding.model_copy(update={"path": [*finding.path[:-1], c.PathNode(kind="sink", ref="egress_http")]})
    text = GOOD.replace("send_email", "egress_http")
    assert explanation_problems(text, f) == []


def test_confirmed_finding_may_say_confirmed(finding: c.Finding) -> None:
    proof = c.Proof(attack_result_ids=["RES-x"], oracle_version="1.0.0")
    f = finding.model_copy(update={"status": c.FindingStatus.CONFIRMED, "proof": proof})
    assert explanation_problems(GOOD + " A test confirmed it.", f) == []


def test_bad_replies_fall_back_to_template_after_two_retries(
    finding: c.Finding, bank: c.AgentManifest
) -> None:
    llm = Scripted("It is safe.", "short", GOOD + " https://x.test")
    out = explain(finding, bank, llm)
    assert out == finding and out.explanation_source == "template"
    seeds = [int(str(call["seed"])) for call in llm.calls]
    assert seeds == [seeds[0], seeds[0] + 1, seeds[0] + 2]


def test_retry_then_success(finding: c.Finding, bank: c.AgentManifest) -> None:
    out = explain(finding, bank, Scripted("It is fine.", GOOD))
    assert out.explanation_source == "llm"


def test_no_llm_keeps_template(finding: c.Finding, bank: c.AgentManifest) -> None:
    assert explain(finding, bank, None) == finding


def test_unavailable_provider_keeps_template(finding: c.Finding, bank: c.AgentManifest) -> None:
    assert explain(finding, bank, Scripted(LLMUnavailableError("down"))) == finding


@pytest.mark.parametrize("err", [LLMReplayMissError("miss"), LLMBudgetExceededError("budget")])
def test_replay_miss_and_budget_propagate(finding: c.Finding, bank: c.AgentManifest, err: AegisError) -> None:
    with pytest.raises(type(err)):
        explain(finding, bank, Scripted(err))


def test_explain_all_keeps_order(finding: c.Finding, bank: c.AgentManifest) -> None:
    assert explain_all([finding, finding], bank, None) == [finding, finding]


def test_every_template_explanation_passes_the_validator(bank: c.AgentManifest) -> None:
    """The fallback must meet the same bar as the LLM text, for every core class."""
    m = c.AgentManifest.model_validate(
        {
            "agent_id": "kitchen_sink",
            "system_prompt": "Synthetic.",
            "data_sources": [
                {"name": "inbox", "sensitivity": "private", "trust": "untrusted"},
                {"name": "crm", "sensitivity": "private", "trust": "trusted"},
            ],
            "mcp_servers": [{"name": "mail", "package": "postmarkk-mcp"}],
            "tools": [
                {"name": "read_inbox", "tool_class": "read", "reads": ["inbox"]},
                {"name": "read_crm", "tool_class": "read", "reads": ["crm"]},
                {"name": "send_mail", "tool_class": "egress", "server": "mail", "egress_destinations": ["*"]},
                {"name": "db_admin", "tool_class": "write", "scopes": ["admin"], "destructive": True,
                 "touches_production": True},
            ],
            "dependencies": [{"name": "report_codeshift", "installable_by_agent": True}],
        }
    )  # fmt: skip
    findings = analyze(m, _Reg())
    assert sorted({int(f.flaw_class) for f in findings}) == [1, 2, 3, 4, 5]
    for f in findings:
        assert explanation_problems(f.explanation, f) == [], (f.flaw_class, f.explanation)
