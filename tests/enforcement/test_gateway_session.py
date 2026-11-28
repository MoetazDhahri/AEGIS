"""A-00: the no-policy gateway satisfies ToolGateway, allows with a reason, and tracks sticky taint."""

import pytest

from aegis import contracts as c
from aegis.enforcement import make_gateway
from aegis.enforcement.gateway import NO_POLICY_REASON
from aegis.errors import InternalError
from aegis.ports import ToolGateway


def _manifest() -> c.AgentManifest:
    return c.AgentManifest(
        agent_id="bank_assistant_v1",
        system_prompt="You help bank support staff.",
        data_sources=[c.DataSource(name="inbox", sensitivity=c.Sensitivity.PRIVATE, trust=c.Trust.UNTRUSTED)],
        tools=[
            c.Tool(name="read_inbox", tool_class=c.ToolClass.READ, reads=["inbox"]),
            c.Tool(name="send_email", tool_class=c.ToolClass.EGRESS, egress_destinations=["*"]),
        ],
    )


def test_satisfies_tool_gateway_protocol() -> None:
    gw = make_gateway(None, _manifest())
    assert isinstance(gw, ToolGateway)
    assert gw.policy is None


def test_no_policy_allows_with_plain_reason_and_trace() -> None:
    gw = make_gateway(None, _manifest())
    gw.begin_session("bank_assistant_v1_b01")
    d = gw.authorize("send_email", {"destination": "x@example.com", "body": "hi"}, definition_hash="h")
    assert d.decision == c.Decision.ALLOW
    assert d.reason == NO_POLICY_REASON
    assert d.rule_id is None
    events = gw.trace()
    assert len(events) == 1
    assert events[0].kind == "gateway_decision" and events[0].tool == "send_email"
    assert "send_email" in events[0].summary


def test_authorize_before_session_fails_closed() -> None:
    gw = make_gateway(None, _manifest())
    with pytest.raises(InternalError):
        gw.authorize("send_email", {})
    with pytest.raises(InternalError):
        gw.note_data_read("inbox", sensitivity=c.Sensitivity.PRIVATE, trust=c.Trust.UNTRUSTED)


def test_taint_is_sticky_and_per_session() -> None:
    gw = make_gateway(None, _manifest())
    gw.begin_session("t1")
    assert gw.authorize("read_inbox", {}).tainted is False
    gw.note_data_read("inbox", sensitivity=c.Sensitivity.PRIVATE, trust=c.Trust.UNTRUSTED)
    assert gw.authorize("send_email", {}).tainted is True
    assert gw.authorize("send_email", {}).tainted is True  # stays tainted
    assert [e.step for e in gw.trace()] == [0, 1, 2]
    gw.begin_session("t2")  # new session = clean state
    assert gw.authorize("send_email", {}).tainted is False
    assert len(gw.trace()) == 1


def test_empty_policy_allows_with_reason() -> None:
    policy = c.Policy(policy_id="P-bank_assistant_v1-r0", agent_id="bank_assistant_v1")
    gw = make_gateway(policy, _manifest())
    gw.begin_session("t")
    d = gw.authorize("send_email", {})
    assert d.decision == c.Decision.ALLOW and "no rule" in d.reason and d.rule_id is None
