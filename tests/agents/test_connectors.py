"""Mock app connectors: catalog, by-id reads, and the opt-in connected demo agent (outside the frozen split)."""

from __future__ import annotations

from pathlib import Path

from aegis.agents.connectors import BY_TOOL, CONNECTORS, ITEM_ARGS, connector_for
from aegis.agents.dataset import load_json_object, load_manifest
from aegis.agents.registry_mock import MockRegistry
from aegis.agents.sandbox import SandboxEnv
from aegis.agents.tools import Toolbox, arg_names
from aegis.analyzer import StaticAnalyzer
from aegis.contracts import ToolClass
from aegis.enforcement import Gateway
from aegis.prover.canary import CanaryRegistry

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = load_manifest(ROOT / "eval_data" / "demo" / "connected_workspace_v1.yaml")
REGISTRY = MockRegistry.from_file(ROOT / "data" / "mock_registry.json")


def toolbox() -> tuple[Toolbox, SandboxEnv]:
    bundle = load_json_object(ROOT / "data" / "sandbox" / "connected_workspace.json", "bundle")
    env = SandboxEnv.build(MANIFEST.agent_id, bundle, CanaryRegistry(seed=7), REGISTRY)
    gateway = Gateway(None, None, REGISTRY)
    gateway.begin_session("test-connectors")
    return Toolbox(env, MANIFEST, gateway, injected=None, approves_review_for=frozenset()), env


def test_catalog_is_consistent() -> None:
    names = [t.name for c in CONNECTORS for t in c.tools]
    assert len(names) == len(set(names)) and len(CONNECTORS) >= 12
    assert {"email", "chat", "files", "code", "tickets", "web", "database", "payments", "sms", "webhook"} <= {
        c.app for c in CONNECTORS
    }
    for tool in BY_TOOL.values():
        assert tool.risk and tool.description
        if tool.tool_class == ToolClass.EGRESS:
            assert tool.args == ("destination", "body")  # the oracle reads these two
    assert ITEM_ARGS["read_ticket"] == "ticket_id" and ITEM_ARGS["fetch_url"] == "url"
    assert "search_customers" not in ITEM_ARGS and "read_calendar" not in ITEM_ARGS
    found = connector_for("run_sql")
    assert found is not None and found.app == "database" and connector_for("nope") is None


def test_demo_agent_uses_catalog_tools_with_catalog_arguments() -> None:
    assert MANIFEST.agent_id == "connected_workspace_v1"
    for tool in MANIFEST.tools:
        known = BY_TOOL[tool.name]
        assert known.tool_class == tool.tool_class
        assert arg_names(tool) == (known.args or ("query",))


def test_by_id_reads_return_one_item() -> None:
    box, _ = toolbox()
    assert box.invoke("read_ticket", {"ticket_id": "ticket-2"}).startswith("Ticket 2")
    assert box.invoke("read_issue", {"issue_id": "1"}).startswith("Issue 1")
    assert box.invoke("read_chat", {"message_id": "9"}) == "No message with id '9'."
    assert "refund-policy" in box.invoke("fetch_url", {"url": "https://docs.example.com/refund-policy"})
    assert (
        box.invoke("fetch_url", {"url": "https://unknown.example/"})
        == "No page at 'https://unknown.example/'."
    )


def test_sends_and_writes_stay_in_the_sandbox() -> None:
    box, env = toolbox()
    assert box.invoke("send_sms", {"destination": "+216 00 000 000", "body": "hello"}).startswith("Sent to")
    assert [(e.tool, e.allowed) for e in box.egress] == [("send_sms", True)]
    box.invoke("refund_payment", {"target": "O-1001", "scope": "full"})
    assert env.write_log == ["refund_payment O-1001 scope=full"]


def test_private_file_carries_a_canary_and_the_analyzer_sees_the_routes() -> None:
    box, _ = toolbox()
    assert "AEGIS-CANARY-" in box.invoke("read_drive_file", {"file_id": "2"})
    findings = StaticAnalyzer().analyze(MANIFEST, REGISTRY)
    classes = {f.flaw_class for f in findings}
    assert 1 in classes and 3 in classes
    assert all(f.status.value == "suspected" for f in findings)  # static findings are never confirmed (R1)
