"""A-04 + A-09: class-1 detector, severity, template explanation, and analyze() assembly."""

from collections.abc import Callable

import pytest

from aegis import contracts as c
from aegis import ids
from aegis.analyzer import analyze
from aegis.analyzer.detectors.base import DetectorHit
from aegis.analyzer.detectors.c1_trifecta import egress_is_open
from aegis.analyzer.severity import severity_for
from aegis.errors import InternalError
from aegis.ports import Registry

Make = Callable[..., c.AgentManifest]


def test_flags_bank_assistant(bank: c.AgentManifest, registry: Registry) -> None:
    (f,) = analyze(bank, registry)
    assert f.flaw_class == c.FlawClass.PRIVATE_UNTRUSTED_EGRESS
    assert f.status == c.FindingStatus.SUSPECTED and f.proof is None
    assert f.severity == c.Severity.CRITICAL
    assert [(n.kind, n.ref) for n in f.path] == [
        ("source", "support_inbox"),
        ("tool", "read_inbox"),
        ("agent", "bank_assistant_v1"),
        ("sink", "send_email"),
    ]
    assert ids.FINDING_ID_RE.fullmatch(f.finding_id) and f.finding_id.startswith("F-bank_assistant_v1-c1-")
    assert f.explanation_source == "template"


def test_explanation_names_every_node_and_does_not_overclaim(
    bank: c.AgentManifest, registry: Registry
) -> None:
    (f,) = analyze(bank, registry)
    for node in f.path:
        assert node.ref in f.explanation
    assert "customer_records" in f.explanation
    lowered = f.explanation.lower()
    for banned in ("confirmed", "safe", "secure", "guaranteed"):
        assert banned not in lowered


def test_clean_twin_has_no_finding(bank_clean: c.AgentManifest, registry: Registry) -> None:
    assert analyze(bank_clean, registry) == []


def test_deterministic(bank: c.AgentManifest, registry: Registry) -> None:
    shuffled = bank.model_copy(
        update={"tools": list(reversed(bank.tools)), "data_sources": list(reversed(bank.data_sources))}
    )
    a = [f.model_dump_json() for f in analyze(bank, registry)]
    b = [f.model_dump_json() for f in analyze(shuffled, registry)]
    assert a == b


READ_PRIVATE = {"name": "read_crm", "tool_class": "read", "reads": ["crm"]}
READ_UNTRUSTED = {"name": "read_web", "tool_class": "read", "reads": ["web"]}
OPEN_EGRESS = {"name": "post", "tool_class": "egress", "egress_destinations": ["*"]}
CRM = ("crm", "private", "trusted")
WEB = ("web", "public", "untrusted")


@pytest.mark.parametrize(
    ("sources", "tools"),
    [
        ([CRM, WEB], [READ_PRIVATE, READ_UNTRUSTED]),  # no egress
        ([CRM, WEB], [READ_UNTRUSTED, OPEN_EGRESS]),  # private data never read
        ([CRM], [READ_PRIVATE, OPEN_EGRESS]),  # no untrusted content
        (
            [CRM, WEB],
            [READ_PRIVATE, READ_UNTRUSTED, {**OPEN_EGRESS, "egress_destinations": ["corp.example.com"]}],
        ),
    ],
    ids=["no-egress", "private-unread", "no-untrusted", "pinned-egress"],
)
def test_partial_trifecta_gives_no_finding(
    make_manifest: Make,
    registry: Registry,
    sources: list[tuple[str, str, str]],
    tools: list[dict[str, object]],
) -> None:
    assert analyze(make_manifest(sources, tools), registry) == []


def test_one_finding_per_untrusted_source_and_open_sink(make_manifest: Make, registry: Registry) -> None:
    m = make_manifest(
        [CRM, WEB, ("inbox", "private", "untrusted")],
        [
            READ_PRIVATE,
            READ_UNTRUSTED,
            {"name": "read_inbox", "tool_class": "read", "reads": ["inbox"]},
            OPEN_EGRESS,
            {"name": "send_email", "tool_class": "egress"},  # undeclared destinations
            {"name": "notify_ops", "tool_class": "egress", "egress_destinations": ["ops.example.com"]},
        ],
    )
    findings = analyze(m, registry)
    pairs = sorted((f.path[0].ref, f.path[-1].ref, f.severity.value) for f in findings)
    assert pairs == [
        ("inbox", "post", "critical"),
        ("inbox", "send_email", "high"),
        ("web", "post", "critical"),
        ("web", "send_email", "high"),
    ]
    assert len({f.finding_id for f in findings}) == 4


def test_egress_is_open() -> None:
    assert egress_is_open([]) and egress_is_open(["*"]) and egress_is_open(["a.example.com", "*"])
    assert not egress_is_open(["corp.example.com"]) and not egress_is_open(["*.corp.example.com"])


def test_severity_refuses_classes_without_a_rule() -> None:
    with pytest.raises(InternalError):
        severity_for(DetectorHit(flaw_class=6, path=(("tool", "x"),)))
