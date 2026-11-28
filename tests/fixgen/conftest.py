"""Fixtures for fixgen tests; helpers live in fixgen_helpers.py."""

from __future__ import annotations

import pytest
from fixgen_helpers import C1_PATH, bank_manifest, confirmed  # type: ignore[import-not-found]

from aegis import contracts as c


@pytest.fixture
def manifest() -> c.AgentManifest:
    return bank_manifest()


@pytest.fixture
def c1() -> c.Finding:
    return confirmed(1, C1_PATH)
