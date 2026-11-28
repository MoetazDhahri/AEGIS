"""Detector for flaw class 1: the lethal trifecta (A-04).

Fires when ONE agent has all three legs:
1. private data it can read            (a data source with sensitivity=private that some tool reads),
2. untrusted content it can read       (a data source with trust=untrusted that some tool reads),
3. an open way to send data out        (an egress tool whose destinations are ``*`` or not declared).

One hit per (untrusted source, open egress tool) pair; path = untrusted source -> reader -> agent -> egress.
A source that is both private and untrusted (a customer inbox) counts for legs 1 and 2.

Not considered on purpose: ``requires_approval`` on the egress tool. A declared approval step is a claim
in the agent's own config, and approvals of many outgoing messages are easy to wave through; the fix
(egress allowlist + taint rule) is still the recommended control. Destinations that are all concrete
(e.g. ``corp.example.com`` or ``*.corp.example.com``) count as pinned, so no hit.
"""

from __future__ import annotations

from typing import Any

from aegis.analyzer.detectors.base import DetectorHit
from aegis.analyzer.graph import nodes_of_kind
from aegis.analyzer.paths import readable_sources, untrusted_to_egress

FLAW_CLASS = 1


def egress_is_open(destinations: list[str]) -> bool:
    return not destinations or "*" in destinations


def detect(g: Any) -> list[DetectorHit]:
    private = readable_sources(g, sensitivity="private")
    untrusted = readable_sources(g, trust="untrusted")
    open_sinks = [s for s in nodes_of_kind(g, "sink") if egress_is_open(g.nodes[s]["egress_destinations"])]
    if not (private and untrusted and open_sinks):
        return []
    private_refs = ",".join(sorted(g.nodes[s]["ref"] for s in private))
    hits = []
    for path in untrusted_to_egress(g, open_sinks):
        sink = f"sink:{path[-1][1]}"
        destinations = g.nodes[sink]["egress_destinations"]
        hits.append(
            DetectorHit(
                flaw_class=FLAW_CLASS,
                path=tuple(path),
                features=(
                    ("private_sources", private_refs),
                    ("egress", "any" if "*" in destinations else "undeclared"),
                ),
            )
        )
    return hits
