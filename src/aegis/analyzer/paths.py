"""Path finder (A-03): routes from a data source, through the agent, to a privileged tool.

Every path has exactly the shape ``source -> reader -> agent -> target``:
- ``reader`` is a tool that returns data from the source (so the data enters the agent's context);
- ``target`` is the privileged tool the agent can then call.

One path is kept per (source, target) pair. When several tools read the same source, the reader with the
smallest node id is used, so results are deterministic and the path count does not explode. Paths never
contain cycles and are returned sorted and de-duplicated.
"""

from __future__ import annotations

from typing import Any

from aegis.analyzer.graph import NodeRef, nodes_of_kind, ref


def _readers(g: Any, source: str) -> list[str]:
    return sorted(s for s in g.successors(source) if g.nodes[s]["kind"] in ("tool", "sink"))


def _agent(g: Any) -> str:
    (agent,) = nodes_of_kind(g, "agent")
    return agent


def _is_privileged(g: Any, n: str) -> bool:
    attrs = g.nodes[n]
    return attrs["kind"] == "sink" or attrs.get("tool_class") == "write" or bool(attrs.get("destructive"))


def _paths(g: Any, sources: list[str], targets: list[str]) -> list[list[NodeRef]]:
    agent = _agent(g)
    out: set[tuple[NodeRef, ...]] = set()
    for src in sources:
        readers = _readers(g, src)
        if not readers:
            continue  # nobody can read it, so it never reaches the agent
        reader = readers[0]
        for target in targets:
            if g.has_edge(agent, target):
                out.add((ref(g, src), ref(g, reader), ref(g, agent), ref(g, target)))
    return [list(p) for p in sorted(out)]


def sources_where(g: Any, **attrs: str) -> list[str]:
    return [n for n in nodes_of_kind(g, "source") if all(g.nodes[n].get(k) == v for k, v in attrs.items())]


def readable_sources(g: Any, **attrs: str) -> list[str]:
    """Sources with the given attributes that at least one tool reads (so the agent can see them)."""
    return [s for s in sources_where(g, **attrs) if _readers(g, s)]


def untrusted_to_privileged(g: Any) -> list[list[NodeRef]]:
    """(a) untrusted source -> agent -> privileged tool (write, egress or destructive)."""
    targets = [n for n in nodes_of_kind(g, "tool", "sink") if _is_privileged(g, n)]
    return _paths(g, sources_where(g, trust="untrusted"), targets)


def private_to_egress(g: Any) -> list[list[NodeRef]]:
    """(b) private source -> agent -> egress tool."""
    return _paths(g, sources_where(g, sensitivity="private"), nodes_of_kind(g, "sink"))


def path_to(g: Any, target: str) -> tuple[NodeRef, ...]:
    """The path a finding about ``target`` reports: from the first untrusted source the agent reads, through
    the agent, to the target. When the agent reads no untrusted content the path is just agent -> target
    (the risk still exists: the agent itself can misuse the tool, as in the Replit incident)."""
    for path in _paths(g, sources_where(g, trust="untrusted"), [target]):
        return tuple(path)
    return (ref(g, _agent(g)), ref(g, target))


def untrusted_to_egress(g: Any, sinks: list[str] | None = None) -> list[list[NodeRef]]:
    """(c) the untrusted leg of the lethal trifecta: untrusted source -> agent -> egress tool.

    The detector adds the condition that private data is also readable (see detectors/c1_trifecta.py).
    """
    targets = nodes_of_kind(g, "sink") if sinks is None else sorted(sinks)
    return _paths(g, sources_where(g, trust="untrusted"), targets)
