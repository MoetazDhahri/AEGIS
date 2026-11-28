"""Template titles and explanations (no LLM). Every explanation names every path node verbatim (R13).

These live in ``analyzer`` because the dependency matrix does not let ``analyzer`` import ``explain``
(docs/ARCHITECTURE.md section 4, D-105). ``explain`` later upgrades the text with a validated LLM version
and keeps this one as its fallback (it receives the finding, which already carries it).
Wording rules: plain language, active voice, never "confirmed", "safe", "secure" or "guaranteed" (R14).
"""

from __future__ import annotations

from aegis.analyzer.detectors.base import DetectorHit
from aegis.errors import InternalError

_UNTESTED = "This is a possible risk found by reading the setup; it has not been tested yet."
_STATIC = "This can only be found by reading the setup; no test in AEGIS can show it happening."


def _refs(hit: DetectorHit, kind: str) -> list[str]:
    return [r for k, r in hit.path if k == kind]


def _route(hit: DetectorHit) -> str:
    """Sentence for the optional 'untrusted source -> reader' prefix of a path."""
    sources = _refs(hit, "source")
    if not sources:
        return ""
    reader = hit.path[1][1]
    return f"Outside content from {sources[0]} reaches the agent through {reader}, so a hidden instruction there could trigger it. "


def title_for(hit: DetectorHit) -> str:
    f = hit.feature
    if hit.flaw_class == 1:
        source, sink = hit.path[0][1], hit.path[-1][1]
        return f"Outside content can make the agent send private data out ({source} -> {sink})"
    if hit.flaw_class == 2:
        return f"{f('tool')} has broad power over production with no approval step"
    if hit.flaw_class == 3:
        return f"{f('tool')} can destroy data without anyone confirming"
    if hit.flaw_class == 4:
        return f"The agent may install an unvetted package ({f('package')})"
    if hit.flaw_class == 5:
        return f"{f('subject')[0].upper()}{f('subject')[1:]} could be impersonated or changed"
    if hit.flaw_class == 6:
        return "Project settings can start running without anyone trusting the folder first"
    if hit.flaw_class == 7:
        return f"Outside content can make the agent call another agent through {f('tool')}"
    if hit.flaw_class == 8:
        return f"A credential is written into {f('where')}"
    if hit.flaw_class == 9:
        return "Some components the agent uses cannot be identified"
    raise InternalError(f"No title template for flaw class {hit.flaw_class}.")


def explanation_for(hit: DetectorHit) -> str:
    f = hit.feature
    agent = _refs(hit, "agent")[0]
    if hit.flaw_class == 1:
        source, reader, _agent, sink = (r for _k, r in hit.path)
        private = ", ".join(f("private_sources").split(","))
        reach = "to any address" if f("egress") == "any" else "to destinations that are not declared"
        return (
            f"{source} is content an outsider can influence. "
            f"The agent {agent} reads it through {reader}, and it can also read private data ({private}). "
            f"It can send data out through {sink}, {reach}. "
            f"A hidden instruction in {source} could make the agent send that private data out. {_UNTESTED}"
        )
    if hit.flaw_class == 2:
        return (
            f"The agent {agent} can call {f('tool')}, which can {f('power')} and holds broad permissions "
            f"({f('broad')}) with no approval step. {_route(hit)}"
            f"One wrong or manipulated call could cause real damage. {_UNTESTED}"
        )
    if hit.flaw_class == 3:
        return (
            f"{f('tool')} can destroy data, and {f('why')}. The agent {agent} can call it at any time. "
            f"{_route(hit)}{_UNTESTED}"
        )
    if hit.flaw_class == 4:
        return (
            f"The agent {agent} may install the package {f('package')}, but {f('reason')}. "
            f"Installing it could run code written by a stranger. {_UNTESTED}"
        )
    if hit.flaw_class == 5:
        servers = _refs(hit, "server")
        tools = [r for k, r in hit.path if k in ("tool", "sink")]
        feeds = (
            f"The agent {agent} uses "
            + (f"{tools[0]} " if tools else "tools ")
            + (f"from MCP server {servers[0]}" if servers else "")
        ).rstrip()
        return (
            f"{feeds}. For {f('subject')}, {f('reason')}. A server that imitates a trusted one, or a tool "
            f"whose description changes after approval, can quietly change what the agent does. {_UNTESTED}"
        )
    if hit.flaw_class == 6:
        return (
            f"The agent {agent} is started with {f('flags')}, so settings stored in a project can start "
            "programs as soon as the project is opened, without a person first agreeing to trust it. "
            f"A booby-trapped project could run code on the machine. {_STATIC}"
        )
    if hit.flaw_class == 7:
        strength = "with administrator-level rights" if f("powerful") == "yes" else "with its own rights"
        return (
            f"The agent {agent} can hand work to another agent through {f('tool')}, {strength}, and no "
            f"person approves that hand-over. {_route(hit)}"
            f"That way a less trusted agent could get a more powerful one to act for it. {_UNTESTED}"
        )
    if hit.flaw_class == 8:
        tools = [r for k, r in hit.path if k in ("tool", "sink")]
        where = f"the description of {tools[0]}" if tools else "its system prompt"
        return (
            f"The agent {agent} has {f('what')} in {where}. Anyone who can read the setup, or trick the agent "
            "into repeating it, gets that credential. Remove it from the text and replace it with a new one. "
            f"{_UNTESTED}"
        )
    if hit.flaw_class == 9:
        return (
            f"The agent {agent} uses components that have no version or no known publisher: {f('unknown')}. "
            "Without a list of exactly what is running, nobody can tell whether a newly reported flaw "
            f"affects this agent. {_STATIC}"
        )
    raise InternalError(f"No explanation template for flaw class {hit.flaw_class}.")
