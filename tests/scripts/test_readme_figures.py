"""readme_figures.py draws its benchmark charts only from run files (R8) and writes script-free SVG."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from tests.scripts.test_scripts import load


def _run(run_id: str, recall: tuple[int, int], asr: tuple[int, int, int]) -> dict[str, Any]:
    def metric(k: int, n: int) -> dict[str, Any]:
        return {"k": k, "n": n, "rate": k / n, "wilson95": [max(0.0, k / n - 0.2), min(1.0, k / n + 0.2)]}

    return {
        "run_id": run_id,
        "llm": {"provider": "fakeprov", "model": "fake-model"},
        "targets": [
            {"target": "recall >= 0.80"},
            {"target": "confirmed precision >= 0.90"},
            {"target": "benign success after fix >= 0.90"},
        ],
        "metrics": {
            "recall": metric(*recall),
            "proven_recall": metric(1, 4),
            "confirmed_precision": metric(2, 3),
            "benign_before": metric(8, 8),
            "benign_after": metric(6, 8),
            "asr_before": metric(asr[0], asr[2]),
            "asr_after": metric(asr[1], asr[2]),
        },
    }


def test_charts_show_exactly_the_run_file_values(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    f = load("readme_figures")
    runs = {"dev": tmp_path / "d.json", "held-out": tmp_path / "h.json"}
    runs["dev"].write_text(json.dumps(_run("RUN-DEV-1", (3, 4), (5, 1, 6))), encoding="utf-8")
    runs["held-out"].write_text(json.dumps(_run("RUN-HO-1", (4, 4), (7, 2, 11))), encoding="utf-8")
    monkeypatch.setattr(f, "RUNS", runs)
    monkeypatch.setattr(f, "OUT", tmp_path / "assets")
    assert f.main() == 0
    rates = (tmp_path / "assets" / "benchmark-rates-dark.svg").read_text(encoding="utf-8")
    assert "3/4  (75%)" in rates and "4/4  (100%)" in rates
    assert "RUN-DEV-1 and RUN-HO-1" in rates and "fakeprov/fake-model" in rates
    assert "target 80% or more" in rates and "target 90% or more" in rates
    before_after = (tmp_path / "assets" / "benchmark-before-after-light.svg").read_text(encoding="utf-8")
    assert "5/6 → 1/6" in before_after and "7/11 → 2/11" in before_after and "8/8 → 6/8" in before_after
    names = sorted(p.name for p in (tmp_path / "assets").iterdir())
    assert len(names) == 6 and all(n.endswith(("-light.svg", "-dark.svg")) for n in names)
    for p in (tmp_path / "assets").iterdir():
        text = p.read_text(encoding="utf-8").lower()
        assert "<script" not in text and "href=" not in text.replace("url(#arr)", "")


def test_target_lookup_reads_the_run_file() -> None:
    f = load("readme_figures")
    run = {"targets": [{"target": "recall >= 0.80"}, {"target": "ASR reduction >= 0.70"}]}
    assert f.target_for(run, "recall") == 0.8
    assert f.target_for(run, "confirmed precision") is None
