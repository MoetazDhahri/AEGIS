"""Deterministic severity table (D-103). Never decided by an LLM.

| Class | Condition                                              | Severity |
|-------|--------------------------------------------------------|----------|
| 1     | egress tool may send to any destination (``*``)        | critical |
| 1     | egress tool declares no destinations (unknown reach)   | high     |

Rows for classes 2-5 are added with their detectors (A-05..A-08). Asking for a class that has no row
raises InternalError instead of guessing a value.
"""

from __future__ import annotations

from aegis.analyzer.detectors.base import DetectorHit
from aegis.contracts import Severity
from aegis.errors import InternalError


def severity_for(hit: DetectorHit) -> Severity:
    if hit.flaw_class == 1:
        return Severity.CRITICAL if hit.feature("egress") == "any" else Severity.HIGH
    raise InternalError(
        f"No severity rule exists for flaw class {hit.flaw_class}.",
        hint="Add a row to analyzer/severity.py together with the detector.",
    )
