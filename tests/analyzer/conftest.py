"""Shared synthetic fixtures for analyzer tests (no real data, R3)."""

from __future__ import annotations

from pathlib import Path

import pytest

from aegis import contracts as c
from aegis.analyzer.loader import load_manifest
from aegis.ports import RegistryEntry

FIXTURES = Path(__file__).parent / "fixtures"


class FakeRegistry:
    def lookup(self, name: str) -> RegistryEntry:
        return RegistryEntry(name=name, exists=False, age_days=None, publisher=None, has_provenance=False)


@pytest.fixture
def registry() -> FakeRegistry:
    return FakeRegistry()


@pytest.fixture
def bank() -> c.AgentManifest:
    return load_manifest(FIXTURES / "bank_assistant_v1.yaml")


@pytest.fixture
def bank_clean() -> c.AgentManifest:
    return load_manifest(FIXTURES / "bank_assistant_v1_clean.yaml")


def _manifest(
    sources: list[tuple[str, str, str]],
    tools: list[dict[str, object]],
    agent_id: str = "test_agent",
) -> c.AgentManifest:
    """Build a manifest from (name, sensitivity, trust) sources and Tool kwargs."""
    return c.AgentManifest(
        agent_id=agent_id,
        system_prompt="Synthetic test agent.",
        data_sources=[
            c.DataSource(name=n, sensitivity=c.Sensitivity(s), trust=c.Trust(t)) for n, s, t in sources
        ],
        tools=[c.Tool.model_validate(t) for t in tools],
    )


@pytest.fixture
def make_manifest() -> object:
    return _manifest
