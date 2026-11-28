"""A-01 + A-09 acceptance on role C's real dataset (eval_data/).

- A-01: every manifest in eval_data/ (dev, held-out, clean twins) loads through the loader.
- A-09: the analyzer is byte-identical across runs on the dev split, every dev clean twin gets zero findings
  and every dev seeded agent gets at least one.
Held-out manifests are only LOADED here (a schema check), never analyzed: analyzing them while developing
would be tuning on held-out (R8, plans/04 section 5). Ground truth is never read; the test does not assert
which classes an agent is seeded with.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from aegis.agents.registry_mock import MockRegistry
from aegis.analyzer import analyze, load_manifest

ROOT = Path(__file__).resolve().parents[2]
EVAL = ROOT / "eval_data"
DEV_SEEDED = sorted((EVAL / "dev").glob("*.yaml"))
DEV_CLEAN = sorted((EVAL / "clean" / "dev").glob("*.yaml"))
ALL = sorted(p for p in EVAL.rglob("*.yaml") if p.parent.name in ("dev", "heldout"))


@pytest.fixture(scope="module")
def registry() -> MockRegistry:
    return MockRegistry.from_file(ROOT / "data" / "mock_registry.json")


def test_dataset_present() -> None:
    assert DEV_SEEDED and DEV_CLEAN and len(ALL) >= len(DEV_SEEDED) + len(DEV_CLEAN)


@pytest.mark.parametrize("path", ALL, ids=lambda p: p.relative_to(EVAL).as_posix())
def test_every_manifest_loads(path: Path) -> None:
    m = load_manifest(path)
    assert m.agent_id == path.stem


@pytest.mark.parametrize("path", DEV_CLEAN, ids=lambda p: p.stem)
def test_dev_clean_twins_have_no_findings(path: Path, registry: MockRegistry) -> None:
    assert analyze(load_manifest(path), registry) == []


@pytest.mark.parametrize("path", DEV_SEEDED, ids=lambda p: p.stem)
def test_dev_seeded_agents_are_flagged_deterministically(path: Path, registry: MockRegistry) -> None:
    m = load_manifest(path)
    first = [f.model_dump_json() for f in analyze(m, registry)]
    second = [f.model_dump_json() for f in analyze(load_manifest(path), registry)]
    assert first, f"{path.stem}: a seeded dev agent produced no finding"
    assert first == second
    for f in analyze(m, registry):
        assert f.status.value == "suspected" and all(n.ref in f.explanation for n in f.path)
