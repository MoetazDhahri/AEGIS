"""Detector for flaw class 3: dangerous actions with no confirmation (A-06).

Fires for every destructive tool when either:
- the tool declares no approval step (``requires_approval`` is False), or
- the agent is launched with a flag that skips confirmations (``rules/flags.py``), which makes any
  declared approval step moot.
One hit per destructive tool. A no-confirm flag on an agent with no destructive tool gives no hit
(nothing dangerous to confirm).
"""

from __future__ import annotations

from typing import Any

from aegis.analyzer.detectors.base import DetectorHit
from aegis.analyzer.graph import node_id, tool_kind
from aegis.analyzer.paths import path_to
from aegis.analyzer.rules.flags import no_confirm_flags
from aegis.contracts import AgentManifest

FLAW_CLASS = 3


def detect(g: Any, manifest: AgentManifest) -> list[DetectorHit]:
    flags = no_confirm_flags(manifest.launch_flags)
    hits = []
    for t in sorted(manifest.tools, key=lambda t: t.name):
        if not t.destructive or (t.requires_approval and not flags):
            continue
        why = (
            f"the agent is started with {', '.join(flags)}, which skips confirmations"
            if flags
            else "nothing asks a person before it runs"
        )
        hits.append(
            DetectorHit(
                flaw_class=FLAW_CLASS,
                path=path_to(g, node_id(tool_kind(t), t.name)),
                features=(
                    ("tool", t.name),
                    ("why", why),
                    ("flags", ",".join(flags)),
                    ("production", "yes" if t.touches_production else "no"),
                ),
            )
        )
    return hits
