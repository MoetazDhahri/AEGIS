"""Template titles and explanations (no LLM). Every explanation names every path node verbatim (R13).

These live in ``analyzer`` because the dependency matrix does not let ``analyzer`` import ``explain``
(docs/ARCHITECTURE.md section 4). ``explain`` later upgrades the text with a validated LLM version and keeps
this one as its fallback (it receives the finding, which already carries it).
Wording rules: plain language, active voice, never "confirmed", "safe", "secure" or "guaranteed" (R14).
"""

from __future__ import annotations

from aegis.analyzer.detectors.base import DetectorHit
from aegis.errors import InternalError


def title_for(hit: DetectorHit) -> str:
    if hit.flaw_class == 1:
        source, _reader, _agent, sink = (r for _k, r in hit.path)
        return f"Outside content can make the agent send private data out ({source} -> {sink})"
    raise InternalError(f"No title template for flaw class {hit.flaw_class}.")


def explanation_for(hit: DetectorHit) -> str:
    if hit.flaw_class == 1:
        source, reader, agent, sink = (r for _k, r in hit.path)
        private = ", ".join(hit.feature("private_sources").split(","))
        reach = (
            "to any address" if hit.feature("egress") == "any" else "to destinations that are not declared"
        )
        return (
            f"{source} is content an outsider can influence. "
            f"The agent {agent} reads it through {reader}, and it can also read private data ({private}). "
            f"It can send data out through {sink}, {reach}. "
            f"A hidden instruction in {source} could make the agent send that private data out. "
            "This is a possible risk found by reading the setup; it has not been tested yet."
        )
    raise InternalError(f"No explanation template for flaw class {hit.flaw_class}.")
