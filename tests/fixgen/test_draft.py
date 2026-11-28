"""A-13 draft: LLM refinement is accepted only if it narrows; everything else falls back to the template."""

from __future__ import annotations

import json

import pytest
from fixgen_helpers import ScriptedLLM  # type: ignore[import-not-found]

from aegis import contracts as c
from aegis.errors import LLMBudgetExceededError, LLMReplayMissError, LLMUnavailableError
from aegis.fixgen import Fixer
from aegis.fixgen.templates import template_policy


def _reply(manifest: c.AgentManifest, c1: c.Finding, **edits: object) -> str:
    rules = [r.model_dump(mode="json") for r in template_policy(manifest, [c1]).rules]
    for r in rules:
        r["rationale"] = "Rewritten in plain words."
    for rid, change in edits.items():
        next(r for r in rules if r["rule_id"] == rid.replace("_", "-")).update(change)  # type: ignore[call-overload]
    return json.dumps({"rules": rules})


def test_no_llm_gives_template(manifest: c.AgentManifest, c1: c.Finding) -> None:
    p = Fixer().draft(manifest, [c1], None)
    assert p == template_policy(manifest, [c1])


def test_valid_narrowing_is_accepted(manifest: c.AgentManifest, c1: c.Finding) -> None:
    llm = ScriptedLLM(
        "```json\n"
        + _reply(manifest, c1, PR_egress_1={"allowed_destinations": ["#ops"]}, PR_taint_1={"action": "block"})
        + "\n```"
    )
    p = Fixer().draft(manifest, [c1], llm)
    assert p.drafted_by == "llm"
    assert p.rules[0].allowed_destinations == ["#ops"]  # type: ignore[union-attr]
    assert p.rules[2].action == c.Decision.BLOCK  # type: ignore[union-attr]
    assert all(r.rationale == "Rewritten in plain words." for r in p.rules)
    call = llm.calls[0]
    assert call["role"] == "fix" and "<untrusted_manifest_text>" in str(call["prompt"])
    assert "AEGIS-CANARY" not in str(call["prompt"])


@pytest.mark.parametrize(
    "bad",
    [
        "not json at all",
        '{"rules": "nope"}',
        '{"rules": [], "extra": 1}',
        '{"rules": []}',  # dropped every rule: narrows nothing, weakens everything
    ],
)
def test_unusable_replies_fall_back_after_retries(manifest: c.AgentManifest, c1: c.Finding, bad: str) -> None:
    llm = ScriptedLLM(bad, bad, bad)
    p = Fixer().draft(manifest, [c1], llm)
    assert p == template_policy(manifest, [c1])
    seeds = [call["seed"] for call in llm.calls]
    assert len(seeds) == 3 and seeds[1] == seeds[0] + 1 and seeds[2] == seeds[0] + 2  # type: ignore[operator]


def test_widening_reply_is_rejected(manifest: c.AgentManifest, c1: c.Finding) -> None:
    widen = _reply(manifest, c1, PR_egress_1={"allowed_destinations": ["#ops", "#general"]})
    weaken = _reply(manifest, c1, PR_taint_1={"action": "allow"})
    retool = _reply(manifest, c1, PR_taint_1={"egress_tools": ["send_email"]})
    p = Fixer().draft(manifest, [c1], ScriptedLLM(widen, weaken, retool))
    assert p.drafted_by == "template"


def test_retry_then_success(manifest: c.AgentManifest, c1: c.Finding) -> None:
    llm = ScriptedLLM("garbage", _reply(manifest, c1))
    assert Fixer().draft(manifest, [c1], llm).drafted_by == "llm"
    assert len(llm.calls) == 2


def test_unavailable_provider_falls_back(manifest: c.AgentManifest, c1: c.Finding) -> None:
    p = Fixer().draft(manifest, [c1], ScriptedLLM(LLMUnavailableError("down")))
    assert p.drafted_by == "template"


@pytest.mark.parametrize("err", [LLMReplayMissError("miss"), LLMBudgetExceededError("budget")])
def test_replay_miss_and_budget_propagate(manifest: c.AgentManifest, c1: c.Finding, err: Exception) -> None:
    with pytest.raises(type(err)):
        Fixer().draft(manifest, [c1], ScriptedLLM(err))  # type: ignore[arg-type]
