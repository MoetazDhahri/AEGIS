"""What every detector returns. ``analyze`` turns hits into ``Finding`` objects (ids, severity, text)."""

from __future__ import annotations

from dataclasses import dataclass, field

from aegis.analyzer.graph import NodeRef


@dataclass(frozen=True)
class DetectorHit:
    flaw_class: int
    path: tuple[NodeRef, ...]
    # Facts the severity table and the template explanation need. Values are plain, hashable data.
    features: tuple[tuple[str, str], ...] = field(default_factory=tuple)

    def feature(self, key: str, default: str = "") -> str:
        return dict(self.features).get(key, default)
