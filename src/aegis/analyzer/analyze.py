"""Static audit entry point (role A). Facade: ``analyze(manifest, registry) -> list[Finding]``.

A-00 STUB: returns no findings so the other roles can wire the pipeline end to end before the
detectors exist (plans/00-MASTER-PLAN.md section 4, anti-blocking rule). The real implementation
(A-01..A-09) builds the path graph, runs the detectors and returns ``suspected`` findings only (R1).

Pure and deterministic: no LLM, no I/O, no clock, no randomness (R2, R15).
"""

from __future__ import annotations

from aegis.contracts import AgentManifest, Finding
from aegis.ports import Registry


def analyze(manifest: AgentManifest, registry: Registry) -> list[Finding]:
    """Return the static findings for ``manifest`` (all ``suspected``). Stub: always empty."""
    del manifest, registry  # unused until the detectors land (A-04..A-08)
    return []
