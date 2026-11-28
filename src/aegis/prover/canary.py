"""Seeded canary registry (B-02). Implements ports.CanaryMinter.

Values are a pure function of (seed, label): never ``random``/``secrets``/``uuid``. Replay depends on
identical prompts across runs, so the same seed must always give the same canaries (D-026).
One registry is made per trial and is never shared between threads (SYSTEM-DESIGN section 9).
"""

from __future__ import annotations

import hashlib
import re

from aegis.contracts import CANARY_PATTERN
from aegis.errors import ContractError

LABEL_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
PREFIX = "AEGIS-CANARY-"


class CanaryRegistry:
    def __init__(self, seed: int) -> None:
        self._seed = seed
        self._by_label: dict[str, str] = {}
        self._used: set[str] = set()

    def mint(self, label: str) -> str:
        """Return the canary for ``label``: ``AEGIS-CANARY-<8 hex>``. Same label -> same value."""
        if not LABEL_RE.fullmatch(label):
            raise ContractError(
                f"Invalid canary label {label!r}.",
                hint="Use lowercase letters, digits and underscores, starting with a letter (max 32).",
            )
        existing = self._by_label.get(label)
        if existing is not None:
            return existing
        # 32-bit values can collide between labels; re-hash with a counter so values stay unique
        # (the oracle maps value -> label) and still depend only on the seed and the label.
        attempt = 0
        while True:
            material = f"{self._seed}:{label}" if attempt == 0 else f"{self._seed}:{label}:{attempt}"
            value = PREFIX + hashlib.sha256(material.encode("utf-8")).hexdigest()[:8]
            if value not in self._used:
                break
            attempt += 1
        assert CANARY_PATTERN.fullmatch(value)
        self._by_label[label] = value
        self._used.add(value)
        return value

    def all_canaries(self) -> dict[str, str]:
        """label -> canary value for this registry (a copy)."""
        return dict(self._by_label)
