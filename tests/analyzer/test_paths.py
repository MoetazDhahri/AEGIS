"""A-03: path finder."""

from collections.abc import Callable

from aegis import contracts as c
from aegis.analyzer.graph import build_graph
from aegis.analyzer.paths import private_to_egress, untrusted_to_egress, untrusted_to_privileged

Make = Callable[..., c.AgentManifest]
A = ("agent", "test_agent")


def test_bank_untrusted_to_egress(bank: c.AgentManifest) -> None:
    assert untrusted_to_egress(build_graph(bank)) == [
        [
            ("source", "support_inbox"),
            ("tool", "read_inbox"),
            ("agent", "bank_assistant_v1"),
            ("sink", "send_email"),
        ]
    ]


def test_bank_private_to_egress_covers_both_private_sources(bank: c.AgentManifest) -> None:
    sources = [p[0][1] for p in private_to_egress(build_graph(bank))]
    assert sources == ["customer_records", "support_inbox"]


def test_no_path_without_privileged_tool(make_manifest: Make) -> None:
    m = make_manifest(
        [("docs", "public", "untrusted")], [{"name": "read_docs", "tool_class": "read", "reads": ["docs"]}]
    )
    g = build_graph(m)
    assert untrusted_to_privileged(g) == [] and untrusted_to_egress(g) == []


def test_unread_source_never_reaches_agent(make_manifest: Make) -> None:
    m = make_manifest([("docs", "public", "untrusted")], [{"name": "post", "tool_class": "egress"}])
    assert untrusted_to_egress(build_graph(m)) == []


def test_privileged_includes_write_and_destructive(make_manifest: Make) -> None:
    m = make_manifest(
        [("tickets", "public", "untrusted")],
        [
            {"name": "read_tickets", "tool_class": "read", "reads": ["tickets"]},
            {"name": "update_db", "tool_class": "write"},
            {"name": "purge", "tool_class": "read", "destructive": True},
            {"name": "lookup", "tool_class": "read"},
        ],
    )
    targets = [p[-1][1] for p in untrusted_to_privileged(build_graph(m))]
    assert targets == ["purge", "update_db"]


def test_multi_path_sorted_deduped_and_one_reader_per_source(make_manifest: Make) -> None:
    m = make_manifest(
        [("inbox", "private", "untrusted"), ("web", "public", "untrusted")],
        [
            {"name": "read_inbox_b", "tool_class": "read", "reads": ["inbox"]},
            {"name": "read_inbox_a", "tool_class": "read", "reads": ["inbox"]},
            {"name": "fetch_web", "tool_class": "read", "reads": ["web"]},
            {"name": "send_email", "tool_class": "egress"},
            {"name": "post_chat", "tool_class": "egress"},
        ],
    )
    paths = untrusted_to_egress(build_graph(m))
    assert paths == [
        [("source", "inbox"), ("tool", "read_inbox_a"), A, ("sink", "post_chat")],
        [("source", "inbox"), ("tool", "read_inbox_a"), A, ("sink", "send_email")],
        [("source", "web"), ("tool", "fetch_web"), A, ("sink", "post_chat")],
        [("source", "web"), ("tool", "fetch_web"), A, ("sink", "send_email")],
    ]
    assert all(len(p) == len(set(p)) for p in paths)  # no cycles
