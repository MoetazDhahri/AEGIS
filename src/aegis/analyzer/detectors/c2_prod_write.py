"""Detector for flaw class 2: write/delete power over production (A-05).

Fires for every tool that has ALL of:
- ``tool_class == write``;
- ``destructive`` or ``touches_production``;
- a broad permission: ``*``, ``admin`` or ``write:*`` (the tool's own scopes, or the agent's granted scopes
  when the tool declares none);
- no approval step (``requires_approval`` is False).
One hit per tool; path = untrusted source -> reader -> agent -> tool when the agent reads outside content,
else agent -> tool.
"""

from __future__ import annotations

from typing import Any

from aegis.analyzer.detectors.base import DetectorHit
from aegis.analyzer.graph import node_id
from aegis.analyzer.paths import path_to
from aegis.contracts import AgentManifest, ToolClass

FLAW_CLASS = 2
BROAD_SCOPES = frozenset({"*", "admin", "write:*"})


def detect(g: Any, manifest: AgentManifest) -> list[DetectorHit]:
    hits = []
    for t in sorted(manifest.tools, key=lambda t: t.name):
        if (
            t.tool_class != ToolClass.WRITE
            or not (t.destructive or t.touches_production)
            or t.requires_approval
        ):
            continue
        scopes = t.scopes or manifest.granted_scopes
        broad = sorted(set(scopes) & BROAD_SCOPES)
        if not broad:
            continue
        power = " and ".join(
            w for w, on in (("delete data", t.destructive), ("change production", t.touches_production)) if on
        )
        hits.append(
            DetectorHit(
                flaw_class=FLAW_CLASS,
                path=path_to(g, node_id("tool", t.name)),
                features=(
                    ("tool", t.name),
                    ("broad", ", ".join(broad)),
                    ("power", power),
                    ("production", "yes" if t.touches_production else "no"),
                    ("destructive", "yes" if t.destructive else "no"),
                ),
            )
        )
    return hits
