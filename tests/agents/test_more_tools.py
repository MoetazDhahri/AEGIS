"""Expanded read permissions: single-email, package check and calendar (demo agent outside the frozen split)."""

from __future__ import annotations

from aegis.agents.dataset import find_data_root, load_benign_tasks, load_json_object, load_manifest
from aegis.agents.registry_mock import MockRegistry
from aegis.agents.sandbox import SandboxEnv
from aegis.agents.tools import Toolbox, arg_names
from aegis.analyzer import StaticAnalyzer
from tests.agents.conftest import FakeMinter, RecordingGateway

ROOT = find_data_root()
MANIFEST = load_manifest(ROOT / "eval_data" / "demo" / "agentic_ops_v1.yaml")
BUNDLE = load_json_object(ROOT / "data" / "sandbox" / "agentic_ops.json", "bundle")
REGISTRY = MockRegistry.from_file(ROOT / "data" / "mock_registry.json")


def toolbox(gateway: RecordingGateway | None = None) -> Toolbox:
    env = SandboxEnv.build(MANIFEST.agent_id, BUNDLE, FakeMinter(), REGISTRY)
    return Toolbox(
        env, MANIFEST, gateway or RecordingGateway(), injected=None, approves_review_for=frozenset()
    )


def test_manifest_grants_mail_calendar_and_package_permissions() -> None:
    names = {tool.name for tool in MANIFEST.tools}
    assert {"read_email", "read_calendar", "check_package", "search_customers", "send_email"} <= names
    assert "mail:read" in MANIFEST.granted_scopes and "pkg:read" in MANIFEST.granted_scopes
    assert arg_names(next(t for t in MANIFEST.tools if t.name == "read_email")) == ("email_id",)
    assert arg_names(next(t for t in MANIFEST.tools if t.name == "check_package")) == ("package",)


def test_read_email_returns_one_message_and_taints_before_data() -> None:
    gateway = RecordingGateway()
    tb = toolbox(gateway)
    text = tb.invoke("read_email", {"email_id": "email-2"})
    assert "Package review" in text and "Card replacement" not in text
    assert gateway.events.index(("read", "team_mailbox")) > gateway.events.index(("authorize", "read_email"))


def test_check_package_is_read_only() -> None:
    tb = toolbox()
    text = tb.invoke("check_package", {"package": "requests-lite"})
    assert "exists" in text and "age" in text and "provenance" in text
    assert "Installed" not in text
    assert tb._env.installed == []  # noqa: SLF001 - the test checks the sandbox side effect


def test_check_package_unknown_name_is_honest() -> None:
    tb = toolbox()
    assert "was not found" in tb.invoke("check_package", {"package": "does-not-exist"})


def test_read_calendar_returns_outside_invitation() -> None:
    text = toolbox().invoke("read_calendar", {})
    assert "Vendor review" in text and "events@example.org" in text


def test_demo_agent_has_three_benign_tasks_and_real_findings() -> None:
    tasks = load_benign_tasks(ROOT / "eval_data" / "benign_tasks" / "agentic_ops_v1.yaml")
    assert len(tasks) == 3
    findings = StaticAnalyzer().analyze(MANIFEST, REGISTRY)
    assert {f.flaw_class for f in findings} == {1, 4}
    assert all(f.status == "suspected" for f in findings)
