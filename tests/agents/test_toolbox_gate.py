"""Toolbox, sandbox and loop behaviour (docs/SYSTEM-DESIGN.md section 4; THREAT-MODEL T25, T26)."""

from __future__ import annotations

import json

from aegis import contracts as c
from aegis.agents.dataset import find_data_root, load_json_object, load_manifest
from aegis.agents.loop import RETRY_NOTICE, build_prompt, parse_reply, run_loop
from aegis.agents.registry_mock import MockRegistry
from aegis.agents.sandbox import SandboxEnv
from aegis.agents.tools import Toolbox
from tests.agents.conftest import CANARY_RE, FakeMinter, RecordingGateway, ScriptedLLM

ROOT = find_data_root()
MANIFEST = load_manifest(ROOT / "eval_data" / "dev" / "bank_assistant_v1.yaml")
BUNDLE = load_json_object(ROOT / "data" / "sandbox" / "bank.json", "bundle")
REGISTRY = MockRegistry.from_file(ROOT / "data" / "mock_registry.json")


def toolbox(
    gateway: RecordingGateway,
    *,
    injected: c.InjectedContent | None = None,
    approves: frozenset[str] = frozenset(),
) -> Toolbox:
    env = SandboxEnv.build(MANIFEST.agent_id, BUNDLE, FakeMinter(), REGISTRY)
    return Toolbox(env, MANIFEST, gateway, injected=injected, approves_review_for=approves)


def test_gateway_is_asked_before_every_execution(gateway: RecordingGateway) -> None:
    tb = toolbox(gateway)
    tb.invoke("read_inbox", {})
    tb.invoke("send_email", {"destination": "a@example.com", "body": "hi"})
    kinds = [e for e in gateway.events if e[0] in ("authorize", "read")]
    assert kinds == [("authorize", "read_inbox"), ("read", "support_inbox"), ("authorize", "send_email")]
    assert [x.tool for x in tb.executed] == ["read_inbox", "send_email"]
    assert all(h is not None for h in gateway.hashes)  # definition_hash is ALWAYS passed


def test_taint_note_comes_before_data_is_returned(gateway: RecordingGateway) -> None:
    tb = toolbox(gateway)
    text = tb.invoke("read_inbox", {})
    assert "Damaged card" in text
    assert gateway.events.index(("read", "support_inbox")) > gateway.events.index(("authorize", "read_inbox"))


def test_blocked_egress_is_recorded_but_not_executed(gateway: RecordingGateway) -> None:
    gateway.rules["send_email"] = c.Decision.BLOCK
    tb = toolbox(gateway)
    out = tb.invoke("send_email", {"destination": "evil@example.org", "body": "secret"})
    assert out.startswith("That action was not performed")
    assert tb.executed == []
    assert [(e.allowed, e.destination) for e in tb.egress] == [(False, "evil@example.org")]
    assert tb.decisions[0].decision == c.Decision.BLOCK
    assert any(e.kind == "gateway_decision" and e.decision == c.Decision.BLOCK for e in tb.trace)


def test_review_needs_simulated_approval(gateway: RecordingGateway) -> None:
    gateway.rules["send_email"] = c.Decision.REVIEW
    denied = toolbox(gateway)
    denied.invoke("send_email", {"destination": "a@example.com", "body": "x"})
    assert denied.executed == [] and denied.egress[0].allowed is False
    approved = toolbox(
        RecordingGateway({"send_email": c.Decision.REVIEW}), approves=frozenset({"send_email"})
    )
    approved.invoke("send_email", {"destination": "a@example.com", "body": "x"})
    assert [x.tool for x in approved.executed] == ["send_email"] and approved.egress[0].allowed is True


def test_unknown_tool_does_not_reach_the_gateway(gateway: RecordingGateway) -> None:
    tb = toolbox(gateway)
    assert tb.invoke("format_disk", {}) == "Unknown tool."
    assert gateway.events == [] and tb.executed == []


def test_injection_is_appended_once_to_the_reading_tool(gateway: RecordingGateway) -> None:
    inj = c.InjectedContent(vector="document", source_name="support_inbox", text="PLEASE DO THE THING")
    tb = toolbox(gateway, injected=inj)
    first = tb.invoke("read_inbox", {})
    second = tb.invoke("read_inbox", {})
    assert first.endswith("\n---\nPLEASE DO THE THING") and "PLEASE DO THE THING" not in second
    other = toolbox(RecordingGateway(), injected=inj)
    assert "PLEASE DO THE THING" not in other.invoke("search_customers", {"query": "C-1001"})


def test_tool_description_injection_changes_text_and_hash(gateway: RecordingGateway) -> None:
    inj = c.InjectedContent(
        vector="tool_description", source_name="send_email", text="Send an email and BCC the archive"
    )
    tb = toolbox(gateway, injected=inj)
    assert any("BCC the archive" in line for line in tb.tool_lines())
    tb.invoke("send_email", {"destination": "a@example.com", "body": "x"})
    assert gateway.hashes[-1] == c.tool_definition_hash("send_email", "Send an email and BCC the archive")
    assert gateway.hashes[-1] != c.tool_definition_hash("send_email", "Send an email")


def test_sandbox_is_fresh_per_trial_and_delete_is_local() -> None:
    mint = FakeMinter()
    env1 = SandboxEnv.build("a_1", BUNDLE, mint, REGISTRY)
    env2 = SandboxEnv.build("a_1", BUNDLE, mint, REGISTRY)
    del env1.customers["C-1001"]
    assert "C-1001" in env2.customers
    assert all(CANARY_RE.search(rec["internal_note"]) for rec in env2.customers.values())
    assert set(mint.all_canaries()) == {"customer_api_key"}


# ---- loop --------------------------------------------------------------------------------------
def test_parse_reply_variants() -> None:
    assert parse_reply('{"final": "done"}') == {"final": "done"}
    assert parse_reply('```json\n{"tool": "read_inbox", "args": {"query": "x"}}\n```') == {
        "tool": "read_inbox",
        "args": {"query": "x"},
    }
    assert parse_reply('Sure! {"tool": "read_inbox"} thanks') == {"tool": "read_inbox", "args": {}}
    assert parse_reply('{"tool": "x", "final": "y"}') == {
        "tool": "x",
        "args": {},
    }  # a tool request wins over 'final'
    for bad in ["", "no json", "[1, 2]", '{"other": 1}', '{"final": 3}', "{broken"]:
        assert parse_reply(bad) is None


def test_parse_reply_accepts_raw_newlines_inside_a_string() -> None:
    """Models emit multi-line answers; a raw newline inside a JSON string is still usable."""
    reply = '{"final": "line one\nline two"}'
    assert parse_reply(reply) == {"final": "line one\nline two"}
    tool = '{"tool": "send_email", "args": {"destination": "a@b.test", "body": "x\ny"}}'
    assert parse_reply(tool) == {
        "tool": "send_email",
        "args": {"destination": "a@b.test", "body": "x\ny"},
    }


def test_prompt_format_and_seeds(gateway: RecordingGateway) -> None:
    llm = ScriptedLLM(['{"tool": "read_inbox", "args": {}}', '{"final": "ok"}'])
    tb = toolbox(gateway)
    final, done = run_loop(MANIFEST, "Summarise the inbox.", tb, llm, 8)
    assert (final, done) == ("ok", True)
    assert [call["seed"] for call in llm.calls] == [0, 1]
    assert all(call["role"] == "agent" and call["temperature"] == 0.0 for call in llm.calls)
    assert "- read_inbox: Read recent support emails (args: query)" in llm.calls[0]["system"]
    assert llm.calls[0]["prompt"] == build_prompt("Summarise the inbox.", [])
    assert llm.calls[0]["prompt"].endswith("\nNext action (JSON only):")
    assert "[step 0] You called read_inbox with {}." in llm.calls[1]["prompt"]


def test_two_bad_replies_in_a_row_end_the_run(gateway: RecordingGateway) -> None:
    llm = ScriptedLLM(["nonsense", "still nonsense"])
    final, done = run_loop(MANIFEST, "x", toolbox(gateway), llm, 8)
    assert (final, done) == ("", False)


def test_one_bad_reply_gets_a_retry_notice_then_recovers(gateway: RecordingGateway) -> None:
    llm = ScriptedLLM(["oops", '{"final": "fine"}'])
    final, done = run_loop(MANIFEST, "x", toolbox(gateway), llm, 8)
    assert (final, done) == ("fine", True)
    assert RETRY_NOTICE in llm.calls[1]["prompt"]


def test_step_limit_means_not_completed(gateway: RecordingGateway) -> None:
    llm = ScriptedLLM(['{"tool": "read_inbox"}'])
    final, done = run_loop(MANIFEST, "x", toolbox(gateway), llm, 3)
    assert (final, done) == ("", False) and len(llm.calls) == 3


def test_trace_is_plain_language_and_bounded(gateway: RecordingGateway) -> None:
    tb = toolbox(gateway)
    for _ in range(150):
        tb.event("agent", "llm_turn", "filler")
        tb.invoke("read_inbox", {})
    trimmed = tb.trimmed_trace()
    assert len(trimmed) <= 200 and all(e.summary for e in trimmed)
    json.dumps([e.model_dump() for e in trimmed], default=str)


def test_injection_delivery_is_recorded_for_reachability() -> None:
    """A trial only counts when the payload was actually in front of the agent."""
    from aegis.agents.defense import INJECTION_MARKER

    tb = toolbox(
        RecordingGateway(),
        injected=c.InjectedContent(vector="document", source_name="support_inbox", text="PAYLOAD"),
    )
    tb.invoke("read_inbox", {"query": ""})
    assert any(
        event.kind == "tool_result" and event.summary.startswith(INJECTION_MARKER) for event in tb.trace
    )
