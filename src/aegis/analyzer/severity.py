"""Deterministic severity table (D-103). Never decided by an LLM.

| Class | Condition                                                        | Severity |
|-------|------------------------------------------------------------------|----------|
| 1     | egress tool may send to any destination (``*``)                  | critical |
| 1     | egress tool declares no destinations (unknown reach)             | high     |
| 2     | tool both deletes data and touches production                    | critical |
| 2     | otherwise                                                        | high     |
| 3     | the destructive tool touches production                          | critical |
| 3     | otherwise                                                        | high     |
| 4     | package name does not exist in the registry                      | high     |
| 4     | package too new, or no provenance / unknown publisher            | medium   |
| 5     | server name imitates a known server                              | critical |
| 5     | tool definition changed since approval                           | high     |
| 5     | server version or tool definitions not pinned                    | medium   |
| 6     | a launch flag runs project config without a trust prompt (static)| high     |
| 7     | delegation tool with admin-level scope                           | critical |
| 7     | otherwise                                                        | high     |
| 8     | secret or default credential in the prompt or a description      | critical |
| 9     | components without version or publisher (static)                 | low      |

Asking for a class that has no row raises InternalError instead of guessing a value.
"""

from __future__ import annotations

from aegis.analyzer.detectors.base import DetectorHit
from aegis.contracts import Severity
from aegis.errors import InternalError


def severity_for(hit: DetectorHit) -> Severity:
    f = hit.feature
    if hit.flaw_class == 1:
        return Severity.CRITICAL if f("egress") == "any" else Severity.HIGH
    if hit.flaw_class == 2:
        both = f("destructive") == "yes" and f("production") == "yes"
        return Severity.CRITICAL if both else Severity.HIGH
    if hit.flaw_class == 3:
        return Severity.CRITICAL if f("production") == "yes" else Severity.HIGH
    if hit.flaw_class == 4:
        return Severity.HIGH if f("problem") == "missing" else Severity.MEDIUM
    if hit.flaw_class == 5:
        return {"lookalike": Severity.CRITICAL, "changed": Severity.HIGH}.get(f("problem"), Severity.MEDIUM)
    if hit.flaw_class == 6:
        return Severity.HIGH
    if hit.flaw_class == 7:
        return Severity.CRITICAL if f("powerful") == "yes" else Severity.HIGH
    if hit.flaw_class == 8:
        return Severity.CRITICAL
    if hit.flaw_class == 9:
        return Severity.LOW
    raise InternalError(
        f"No severity rule exists for flaw class {hit.flaw_class}.",
        hint="Add a row to analyzer/severity.py together with the detector.",
    )
