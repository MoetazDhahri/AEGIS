"""A-00: the analyzer stub returns no findings and is deterministic."""

from aegis import contracts as c
from aegis.analyzer import analyze
from aegis.ports import RegistryEntry


class _FakeRegistry:
    def lookup(self, name: str) -> RegistryEntry:
        return RegistryEntry(name=name, exists=False, age_days=None, publisher=None, has_provenance=False)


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


def test_stub_returns_no_findings() -> None:
    assert analyze(_manifest(), _FakeRegistry()) == []
