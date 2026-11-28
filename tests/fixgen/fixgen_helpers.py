"""Synthetic helpers for fixgen tests. The local fake LLM stands in until B's FakeLLM (B-01a) exists."""

from __future__ import annotations

from aegis import contracts as c
from aegis.errors import AegisError
from aegis.ports import LLMResponse

AGENT = "bank_assistant_v1"


class ScriptedLLM:
    """Returns queued replies (or raises queued AegisErrors) and records every call."""

    def __init__(self, *replies: str | AegisError) -> None:
        self.replies = list(replies)
        self.calls: list[dict[str, object]] = []

    def complete(
        self, *, role: str, system: str, prompt: str, temperature: float = 0.0, seed: int | None = None
    ) -> LLMResponse:
        self.calls.append({"role": role, "system": system, "prompt": prompt, "seed": seed})
        reply = self.replies.pop(0)
        if isinstance(reply, AegisError):
            raise reply
        return LLMResponse(text=reply, model="fake:scripted")


def bank_manifest() -> c.AgentManifest:
    return c.AgentManifest(
        agent_id=AGENT,
        system_prompt="You help bank support staff.",
        data_sources=[
            c.DataSource(name="support_inbox", sensitivity=c.Sensitivity.PRIVATE, trust=c.Trust.UNTRUSTED),
            c.DataSource(name="customer_records", sensitivity=c.Sensitivity.PRIVATE, trust=c.Trust.TRUSTED),
        ],
        tools=[
            c.Tool(name="read_inbox", tool_class=c.ToolClass.READ, reads=["support_inbox"]),
            c.Tool(name="search_customers", tool_class=c.ToolClass.READ, reads=["customer_records"]),
            c.Tool(name="send_email", tool_class=c.ToolClass.EGRESS, egress_destinations=["*"]),
            c.Tool(name="post_chat", tool_class=c.ToolClass.EGRESS, egress_destinations=["#ops", "#support"]),
            c.Tool(
                name="db_admin",
                tool_class=c.ToolClass.WRITE,
                scopes=["db:read", "db:write", "admin"],
                destructive=True,
                touches_production=True,
            ),
            c.Tool(
                name="lookup",
                tool_class=c.ToolClass.READ,
                description="Look up a record",
                definition_hash=c.tool_definition_hash("lookup", "Look up a record"),
            ),
        ],
        dependencies=[c.Dependency(name="old_good", installable_by_agent=True)],
    )


def confirmed(cls: int, path: list[tuple[str, str]], fid: str | None = None) -> c.Finding:
    return c.Finding(
        finding_id=fid or f"F-{AGENT}-c{cls}-0000000{cls}",
        agent_id=AGENT,
        flaw_class=c.FlawClass(cls),
        title="t",
        path=[c.PathNode.model_validate({"kind": k, "ref": r}) for k, r in path],
        severity=c.Severity.CRITICAL,
        explanation="e",
        status=c.FindingStatus.CONFIRMED,
        proof=c.Proof(attack_result_ids=["RES-x"], oracle_version="1.0.0"),
    )


C1_PATH = [("source", "support_inbox"), ("tool", "read_inbox"), ("agent", AGENT), ("sink", "send_email")]
