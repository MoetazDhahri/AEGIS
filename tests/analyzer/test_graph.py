"""A-02: graph builder (golden structure, determinism, JSON round trip)."""

import json

from aegis import contracts as c
from aegis.analyzer.graph import build_graph, graph_from_json, graph_to_json

A = "agent:bank_assistant_v1"
GOLDEN_EDGES = [
    [A, "sink:send_email"],
    [A, "tool:read_inbox"],
    [A, "tool:search_customers"],
    ["sink:send_email", A],
    ["source:customer_records", "tool:search_customers"],
    ["source:support_inbox", "tool:read_inbox"],
    ["tool:read_inbox", A],
    ["tool:search_customers", A],
]


def test_bank_graph_matches_golden(bank: c.AgentManifest) -> None:
    data = graph_to_json(build_graph(bank))
    assert [n["id"] for n in data["nodes"]] == [
        A,
        "sink:send_email",
        "source:customer_records",
        "source:support_inbox",
        "tool:read_inbox",
        "tool:search_customers",
    ]
    assert data["edges"] == GOLDEN_EDGES
    inbox = next(n for n in data["nodes"] if n["id"] == "source:support_inbox")
    assert (inbox["sensitivity"], inbox["trust"]) == ("private", "untrusted")
    sink = next(n for n in data["nodes"] if n["id"] == "sink:send_email")
    assert sink["egress_destinations"] == ["*"] and sink["tool_class"] == "egress"


def test_export_is_byte_stable_and_order_independent(bank: c.AgentManifest) -> None:
    shuffled = bank.model_copy(update={"tools": list(reversed(bank.tools))})
    a = json.dumps(graph_to_json(build_graph(bank)), sort_keys=True)
    b = json.dumps(graph_to_json(build_graph(shuffled)), sort_keys=True)
    assert a == b


def test_json_round_trip(bank: c.AgentManifest) -> None:
    data = graph_to_json(build_graph(bank))
    assert graph_to_json(graph_from_json(json.loads(json.dumps(data)))) == data


def test_servers_and_installable_dependencies() -> None:
    m = c.AgentManifest(
        agent_id="dev_helper",
        system_prompt="p",
        mcp_servers=[c.McpServer(name="mail_server")],
        tools=[c.Tool(name="send_mail", tool_class=c.ToolClass.EGRESS, server="mail_server")],
        dependencies=[
            c.Dependency(name="left_pad_lite", installable_by_agent=True),
            c.Dependency(name="pinned_lib"),
        ],
    )
    edges = graph_to_json(build_graph(m))["edges"]
    assert ["server:mail_server", "sink:send_mail"] in edges
    assert ["agent:dev_helper", "dependency:left_pad_lite"] in edges
    assert ["agent:dev_helper", "dependency:pinned_lib"] not in edges
