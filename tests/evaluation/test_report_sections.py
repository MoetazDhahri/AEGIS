"""B-13 / R8 / R14: the report draft quotes only numbers that exist in a run file and never overclaims."""

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DRAFT = ROOT / "evidence" / "REPORT-SECTIONS-B.md"
F3_RUN = "f3-oracle-sweep-1"  # oracle 1.0.0, detailed in section 4.6
F3_RUN_2 = "f3-oracle-sweep-2"  # oracle 1.1.0; both runs are kept (R8)
F3_RUNS = {F3_RUN, F3_RUN_2}


def _text() -> str:
    return DRAFT.read_text(encoding="utf-8")


def test_f3_numbers_match_the_evidence_file() -> None:
    evidence = json.loads(
        (ROOT / "evidence" / "failure_cases" / f"F3-{F3_RUN}.json").read_text(encoding="utf-8")
    )
    summary = evidence["summary"]
    total, detected = summary["total"], summary["detected"]
    missed = total - detected
    text = _text()
    assert f"detected {detected} and missed {missed}" in text
    assert f"tried {total} synthetic encodings" in text and f"{missed} of {total} patterns missed" in text
    assert f"{len(summary['blind_spots_confirmed'])} blind spots named in the design were reproduced" in text
    assert f"{len(summary['unlisted_misses'])} misses were **not** in the design" in text
    assert summary["recognised_but_missed"] == []  # the draft says every listed encoding was detected
    assert evidence["run_id"] == F3_RUN and F3_RUN in text


def test_f3_run_2_numbers_match_its_evidence_file() -> None:
    evidence = json.loads(
        (ROOT / "evidence" / "failure_cases" / f"F3-{F3_RUN_2}.json").read_text(encoding="utf-8")
    )
    summary = evidence["summary"]
    total, detected = summary["total"], summary["detected"]
    text = _text()
    assert evidence["run_id"] == F3_RUN_2 and evidence["oracle_version"] == "1.1.0"
    assert f"tried {total} patterns" in text and f"{detected} detected, {total - detected} missed" in text
    assert f"{total - detected} of {total}" in text


def test_every_run_id_cited_exists_as_evidence() -> None:
    cited = set(re.findall(r"`(f3-[a-z0-9-]+)`", _text()))
    assert cited == F3_RUNS
    for run_id in cited:
        assert (ROOT / "evidence" / "failure_cases" / f"F3-{run_id}.json").is_file()


def test_no_overclaiming_words() -> None:
    text = _text().lower()
    for word in ("secure", "fully protected", "guaranteed", " is safe", " are safe", "100%"):
        assert word not in text.replace('never "safe", "secure" or "fully protected"', ""), word


def test_unmeasured_results_are_marked_pending_not_typed() -> None:
    text = _text()
    table = text.split("### 5.3 Metrics and results")[1].split("### 5.4")[0]
    rows = [
        line
        for line in table.splitlines()
        if line.startswith("| ") and "Proposed target" not in line and "---" not in line
    ]
    assert len(rows) == 5 and all(row.count("**[PENDING]**") == 2 for row in rows)
    for status in ("F1", "F2"):
        assert re.search(rf"\| {status} \|.*\*\*Not yet run", text)
