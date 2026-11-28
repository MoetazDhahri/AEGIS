"""Static audit entry point (A-09). Facade: ``analyze(manifest, registry) -> list[Finding]``.

manifest -> graph -> detectors -> one ``Finding(status=suspected)`` per hit, with a deterministic id,
severity and template explanation. Same manifest => byte-identical findings.

Detectors wired: core classes 1-5 always; stretch classes 6-9 (A-15) only with ``stretch=True`` (off by
default so they never change the dev/held-out evaluation unless switched on; SYSTEM-DESIGN 3.1 step 5).
Classes 6 and 9 come out with ``proof_mode="static_only"``: they can never be confirmed (R1, R14).
Pure and deterministic: no LLM, no I/O, no clock, no randomness (R2, R15). Never sets ``confirmed`` (R1).
"""

from __future__ import annotations

import logging

from aegis import ids
from aegis.analyzer.detectors import c1_trifecta, c2_prod_write, c3_no_confirm, c4_deps, c5_mcp
from aegis.analyzer.detectors import stretch as _stretch_module
from aegis.analyzer.detectors.base import DetectorHit
from aegis.analyzer.graph import build_graph
from aegis.analyzer.severity import severity_for
from aegis.analyzer.templates import explanation_for, title_for
from aegis.contracts import (
    STATIC_ONLY_CLASSES,
    AgentManifest,
    Finding,
    FindingStatus,
    FlawClass,
    PathNode,
    Severity,
)
from aegis.ports import Registry

MAX_FINDINGS = 50
_SEVERITY_RANK = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3}
_log = logging.getLogger(__name__)


def analyze(manifest: AgentManifest, registry: Registry, *, stretch: bool = False) -> list[Finding]:
    """Return the static findings for ``manifest``, all ``suspected``, sorted by finding id."""
    g = build_graph(manifest)
    hits: list[DetectorHit] = [
        *c1_trifecta.detect(g),
        *c2_prod_write.detect(g, manifest),
        *c3_no_confirm.detect(g, manifest),
        *c4_deps.detect(g, manifest, registry),
        *c5_mcp.detect(g, manifest),
        *(_stretch_module.detect(g, manifest) if stretch else []),
    ]
    findings = {f.finding_id: f for f in (_to_finding(manifest.agent_id, h) for h in hits)}
    result = sorted(findings.values(), key=lambda f: f.finding_id)
    if len(result) > MAX_FINDINGS:
        kept = sorted(result, key=lambda f: (_SEVERITY_RANK[f.severity], f.finding_id))[:MAX_FINDINGS]
        _log.warning(
            "Kept the %d most severe of %d findings",
            MAX_FINDINGS,
            len(result),
            extra={"event": "findings_truncated", "kept": MAX_FINDINGS, "total": len(result)},
        )
        result = sorted(kept, key=lambda f: f.finding_id)
    return result


def _to_finding(agent_id: str, hit: DetectorHit) -> Finding:
    return Finding(
        finding_id=ids.finding_id(agent_id, hit.flaw_class, hit.path),
        agent_id=agent_id,
        flaw_class=FlawClass(hit.flaw_class),
        title=title_for(hit),
        path=[PathNode.model_validate({"kind": k, "ref": r}) for k, r in hit.path],
        severity=severity_for(hit),
        explanation=explanation_for(hit),
        explanation_source="template",
        status=FindingStatus.SUSPECTED,
        proof_mode="static_only" if hit.flaw_class in STATIC_ONLY_CLASSES else "dynamic",
    )


class StaticAnalyzer:
    """Object form of ``analyze`` for ``ports.Analyzer`` (what ``evaluation.pipeline.Deps.analyzer`` expects)."""

    def __init__(self, *, stretch: bool = False) -> None:
        self._stretch = stretch

    def analyze(self, manifest: AgentManifest, registry: Registry) -> list[Finding]:
        return analyze(manifest, registry, stretch=self._stretch)
