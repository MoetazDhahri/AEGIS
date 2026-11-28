"""Graph builder (A-02): the agent manifest as a directed data-flow graph.

Nodes (id = "<kind>:<ref>"):
- ``source``     a data source (attrs: sensitivity, trust)
- ``tool``       a read/write tool (attrs: tool_class, scopes, flags)
- ``sink``       an egress tool, i.e. a tool that can send data outside the agent (same attrs as tool)
- ``agent``      the agent itself (one node)
- ``server``     an MCP server a tool comes from
- ``dependency`` a package the agent may install

Edges:
- source -> tool/sink   the tool returns data from that source (``Tool.reads``)
- tool/sink -> agent    the tool's output enters the agent's context
- agent -> tool/sink    the agent can call the tool
- server -> tool/sink   the tool is provided by that server
- agent -> dependency   the agent may install that package

Pure and deterministic: nodes and edges are inserted in sorted order so exports are byte-stable.
"""

from __future__ import annotations

from typing import Any

import networkx as nx  # type: ignore[import-untyped]

from aegis.contracts import AgentManifest, Tool, ToolClass

NodeRef = tuple[str, str]  # (kind, ref) exactly as in contracts.PathNode


def node_id(kind: str, ref: str) -> str:
    return f"{kind}:{ref}"


def tool_kind(tool: Tool) -> str:
    return "sink" if tool.tool_class == ToolClass.EGRESS else "tool"


def build_graph(manifest: AgentManifest) -> Any:
    """Return an ``nx.DiGraph`` for the manifest. Same manifest => same graph (sorted insertion)."""
    g = nx.DiGraph()
    agent = node_id("agent", manifest.agent_id)
    g.add_node(agent, kind="agent", ref=manifest.agent_id)

    for src in sorted(manifest.data_sources, key=lambda s: s.name):
        g.add_node(
            node_id("source", src.name),
            kind="source",
            ref=src.name,
            sensitivity=src.sensitivity.value,
            trust=src.trust.value,
        )
    for srv in sorted(manifest.mcp_servers, key=lambda s: s.name):
        g.add_node(
            node_id("server", srv.name),
            kind="server",
            ref=srv.name,
            package=srv.package,
            pinned_version=srv.pinned_version,
            publisher=srv.publisher,
        )
    for tool in sorted(manifest.tools, key=lambda t: t.name):
        g.add_node(
            node_id(tool_kind(tool), tool.name),
            kind=tool_kind(tool),
            ref=tool.name,
            tool_class=tool.tool_class.value,
            scopes=sorted(tool.scopes),
            destructive=tool.destructive,
            touches_production=tool.touches_production,
            requires_approval=tool.requires_approval,
            egress_destinations=sorted(tool.egress_destinations),
            server=tool.server,
            definition_hash=tool.definition_hash,
        )
    for dep in sorted(manifest.dependencies, key=lambda d: d.name):
        g.add_node(
            node_id("dependency", dep.name),
            kind="dependency",
            ref=dep.name,
            version=dep.version,
            installable_by_agent=dep.installable_by_agent,
        )

    for tool in sorted(manifest.tools, key=lambda t: t.name):
        tid = node_id(tool_kind(tool), tool.name)
        for src_name in sorted(tool.reads):
            g.add_edge(node_id("source", src_name), tid)
        g.add_edge(tid, agent)
        g.add_edge(agent, tid)
        if tool.server is not None and g.has_node(node_id("server", tool.server)):
            g.add_edge(node_id("server", tool.server), tid)
    for dep in sorted(manifest.dependencies, key=lambda d: d.name):
        if dep.installable_by_agent:
            g.add_edge(agent, node_id("dependency", dep.name))
    return g


def graph_to_json(g: Any) -> dict[str, Any]:
    """Stable JSON-ready form (for the report and for attack prompts): sorted nodes and edges."""
    nodes = [{"id": n, **{k: g.nodes[n][k] for k in sorted(g.nodes[n])}} for n in sorted(g.nodes)]
    edges = [[u, v] for u, v in sorted(g.edges)]
    return {"nodes": nodes, "edges": edges}


def graph_from_json(data: dict[str, Any]) -> Any:
    g = nx.DiGraph()
    for node in data["nodes"]:
        attrs = {k: v for k, v in node.items() if k != "id"}
        g.add_node(node["id"], **attrs)
    for u, v in data["edges"]:
        g.add_edge(u, v)
    return g


def nodes_of_kind(g: Any, *kinds: str) -> list[str]:
    return sorted(n for n in g.nodes if g.nodes[n]["kind"] in kinds)


def ref(g: Any, n: str) -> NodeRef:
    return (str(g.nodes[n]["kind"]), str(g.nodes[n]["ref"]))
