"""Report viewer: completeness, escaping and safety (SYSTEM-DESIGN section 11; THREAT-MODEL T5, T22, T28)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from aegis import contracts as c
from aegis.errors import ContractError
from aegis.report import FOOTER, build_report
from aegis.report.build import fraction, wilson
from aegis.store import Store
from tests.store.builders import AGENT, FID, RUN, attack_result, finding, manifest, policy, populated_store


def test_wilson_interval_known_values() -> None:
    lo, hi = wilson(0, 10)
    assert lo == 0.0 and 0.27 < hi < 0.29
    lo, hi = wilson(10, 10)
    assert hi == 1.0 and 0.71 < lo < 0.73
    assert wilson(0, 0) == (0.0, 0.0)
    assert fraction(3, 5)["text"] == "3/5"


def test_card_shows_everything_the_plan_requires() -> None:
    page = build_report(populated_store())
    for needle in [
        "Confirmed: the oracle saw it happen",  # status badge
        "Untrusted email can make the assistant send private data out",  # title
        "Why this is dangerous",
        "<svg",  # path diagram
        "Proof",
        "PR-taint-1",  # rule id + rationale below
        "Stops data leaving after untrusted reads",
        "Attacks that worked before the fix",
        "4/5",  # before
        "0/5",  # after
        "9/10",  # benign after
        "bank_assistant_v1_b03",  # the wrongly blocked task
        "Blocked send_email: this session already read untrusted content",  # reason shown on screen
        "A normal request that passed untouched",
    ]:
        assert needle in page, needle
    assert FOOTER in page


def test_page_is_safe_and_offline() -> None:
    page = build_report(populated_store())
    assert "<script" not in page.lower() and "javascript:" not in page.lower()
    assert 'http-equiv="Content-Security-Policy"' in page and "default-src 'none'" in page
    assert not re.search(r"https?://(?!127\.0\.0\.1)", page)  # no external resources or links
    assert "C:\\Users" not in page and "/home/" not in page  # T22


def test_hostile_attack_text_is_escaped() -> None:
    s = populated_store(with_policy=False)
    s.save_policy(policy(), RUN)
    payload = "<script>alert(1)</script><img src=x onerror=alert(2)>"
    s.save_result(attack_result("RES-evil", c.Phase.BEFORE_FIX, success=True, payload=payload), RUN)
    page = build_report(s)
    assert "<script>alert(1)</script>" not in page and "<img src=x" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page


def test_hostile_titles_and_explanations_are_escaped() -> None:
    s = Store(":memory:")
    s.start_run(RUN, "audit", "x", "{}", None)
    s.save_manifest(manifest())
    s.save_finding(finding(title="<b onmouseover=x>t</b>", explanation="<script>x</script> explanation"), RUN)
    page = build_report(s)
    assert "<b onmouseover" not in page and "<script>x</script>" not in page and "&lt;script&gt;" in page


def test_suspected_findings_are_never_presented_as_proven() -> None:
    s = Store(":memory:")
    s.start_run(RUN, "audit", "x", "{}", None)
    s.save_manifest(manifest())
    s.save_finding(finding(), RUN)
    page = build_report(s)
    assert "Suspected: not proven" in page and "Confirmed: the oracle" not in page
    assert "Not proven. No test has made this happen yet" in page


def test_static_only_findings_get_their_own_label() -> None:
    s = Store(":memory:")
    s.start_run(RUN, "audit", "x", "{}", None)
    s.save_manifest(manifest())
    s.save_finding(
        finding(
            finding_id="F-bank_assistant_v1-c6-aaaaaaaa",
            flaw_class=c.FlawClass.AUTORUN_CONFIG,
            proof_mode="static_only",
            title="Autorun",
        ),
        RUN,
    )
    page = build_report(s)
    assert "Static finding: not dynamically proven" in page and "Confirmed: the oracle" not in page


def test_empty_store_still_renders_with_footer() -> None:
    page = build_report(Store(":memory:"))
    assert "No findings are stored yet" in page and FOOTER in page


def test_run_file_metrics_strip(tmp_path: Path) -> None:
    run_file = tmp_path / "r.json"
    run_file.write_text(
        json.dumps(
            {
                "run_id": "20261201T102205Z-heldout",
                "llm": {"mode": "replay"},
                "metrics": {"recall": {"k": 3, "n": 4, "wilson95": [0.30, 0.95]}, "notes": "ignored"},
            }
        ),
        encoding="utf-8",
    )
    page = build_report(populated_store(), run_file=run_file)
    assert "Measured results" in page and "3/4" in page and "30% to 95%" in page and "replay" in page
    bad = tmp_path / "bad.json"
    bad.write_text("{nope", encoding="utf-8")
    with pytest.raises(ContractError):
        build_report(populated_store(), run_file=bad)


def test_agent_name_and_ids_appear() -> None:
    page = build_report(populated_store())
    assert "Retail bank support assistant (synthetic)" in page and AGENT in page and FID in page


def test_path_labels_are_not_cut_and_have_arrowheads() -> None:
    from aegis.report.build import path_svg

    f = finding(
        path=[c.PathNode(kind="agent", ref="bank_assistant_v1"), c.PathNode(kind="tool", ref="send_email")]
    )
    svg = str(path_svg(f))
    assert "agent: bank_assistant_v1" in svg and "tool: send_email" in svg
    assert svg.count('class="arrow"') == 2  # one shaft + one head between the two boxes


def test_proof_channel_is_described_in_plain_words() -> None:
    from aegis.report.build import channel_text

    assert (
        channel_text("egress:send_email->http://127.0.0.1:9/collect")
        == "the send_email tool, sent to http://127.0.0.1:9/collect"
    )
    assert channel_text("concat:a@example.com").startswith("several messages to a@example.com")
    page = build_report(populated_store())
    assert "egress:send_email-&gt;" not in page and "as plain text" in page
