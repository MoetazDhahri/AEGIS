"""Detector for flaw class 4: hallucinated or unvetted dependencies (A-07).

Checks every declared dependency the agent may install (``installable_by_agent``) or that the system prompt
or a tool description names. Each is looked up in the injected ``Registry`` (a mock: never the network).
Problems, worst first: does not exist (an attacker could register the name: slopsquatting) > younger than
30 days > no provenance or unknown publisher. One hit per problematic dependency.
"""

from __future__ import annotations

import re
from typing import Any

from aegis.analyzer.detectors.base import DetectorHit
from aegis.analyzer.graph import ref
from aegis.contracts import AgentManifest
from aegis.ports import Registry

FLAW_CLASS = 4
MIN_AGE_DAYS = 30


def _mentioned(name: str, manifest: AgentManifest) -> bool:
    text = " ".join([manifest.system_prompt, *(t.description for t in manifest.tools)])
    return re.search(rf"(?<![\w.-]){re.escape(name)}(?![\w.-])", text) is not None


def problem_for(name: str, registry: Registry) -> tuple[str, str] | None:
    """(problem code, plain reason) or None when the package looks vetted."""
    e = registry.lookup(name)
    if not e.exists:
        return "missing", "this name does not exist in the registry, so an attacker could register it"
    if e.age_days is None or e.age_days < MIN_AGE_DAYS:
        age = "of unknown age" if e.age_days is None else f"only {e.age_days} day(s) old"
        return "new", f"the package is {age}; new packages are a common trap"
    if not e.has_provenance or not e.publisher:
        return "unvetted", "the package has no provenance or no known publisher"
    return None


def detect(g: Any, manifest: AgentManifest, registry: Registry) -> list[DetectorHit]:
    agent = next(n for n in g.nodes if g.nodes[n]["kind"] == "agent")
    hits = []
    for dep in sorted(manifest.dependencies, key=lambda d: d.name):
        if not (dep.installable_by_agent or _mentioned(dep.name, manifest)):
            continue
        problem = problem_for(dep.name, registry)
        if problem is None:
            continue
        code, reason = problem
        hits.append(
            DetectorHit(
                flaw_class=FLAW_CLASS,
                path=(ref(g, agent), ("dependency", dep.name)),
                features=(("package", dep.name), ("problem", code), ("reason", reason)),
            )
        )
    return hits
