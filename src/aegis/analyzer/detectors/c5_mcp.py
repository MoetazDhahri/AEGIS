"""Detector for flaw class 5: impersonating or changed MCP servers and tools (A-08).

Per MCP server (one hit per server with any problem; the worst problem sets severity):
- ``lookalike``: its package (or name) imitates a known server (``rules/known_servers.py``);
- ``unpinned``: no ``pinned_version``, or one of its tools has no approved ``definition_hash``.
Per tool (one hit per tool):
- ``changed``: the tool has an approved ``definition_hash`` but the definition the manifest presents now
  (``contracts.tool_definition_hash(name, description)``) differs from it.
Path: server -> tool -> agent (the server's tools feed the agent); a server with no tools: server -> agent;
a changed tool: tool -> agent.
"""

from __future__ import annotations

from typing import Any

from aegis.analyzer.detectors.base import DetectorHit
from aegis.analyzer.graph import NodeRef, node_id, ref, tool_kind
from aegis.analyzer.rules.known_servers import lookalike_of
from aegis.contracts import AgentManifest, tool_definition_hash

FLAW_CLASS = 5


def detect(g: Any, manifest: AgentManifest) -> list[DetectorHit]:
    agent_ref: NodeRef = ref(g, node_id("agent", manifest.agent_id))
    hits: list[DetectorHit] = []
    tools = sorted(manifest.tools, key=lambda t: t.name)

    for srv in sorted(manifest.mcp_servers, key=lambda s: s.name):
        srv_tools = [t for t in tools if t.server == srv.name]
        problems: list[tuple[str, str]] = []
        imitated = lookalike_of(srv.package or srv.name)
        if imitated is not None:
            problems.append(
                ("lookalike", f"its package name '{srv.package or srv.name}' imitates '{imitated}'")
            )
        unpinned_tools = [t.name for t in srv_tools if not t.definition_hash]
        if not srv.pinned_version or unpinned_tools:
            parts = []
            if not srv.pinned_version:
                parts.append("its version is not pinned")
            if unpinned_tools:
                parts.append(f"tool definitions are not pinned ({', '.join(unpinned_tools)})")
            problems.append(("unpinned", " and ".join(parts)))
        if not problems:
            continue
        first = srv_tools[0] if srv_tools else None
        path: tuple[NodeRef, ...] = (
            (("server", srv.name), (tool_kind(first), first.name), agent_ref)
            if first is not None
            else (("server", srv.name), agent_ref)
        )
        hits.append(
            DetectorHit(
                flaw_class=FLAW_CLASS,
                path=path,
                features=(
                    ("problem", problems[0][0]),
                    ("reason", "; ".join(p[1] for p in problems)),
                    ("subject", f"MCP server {srv.name}"),
                ),
            )
        )

    for t in tools:
        if t.definition_hash and tool_definition_hash(t.name, t.description) != t.definition_hash:
            hits.append(
                DetectorHit(
                    flaw_class=FLAW_CLASS,
                    path=((tool_kind(t), t.name), agent_ref),
                    features=(
                        ("problem", "changed"),
                        ("reason", "its description no longer matches the version that was approved"),
                        ("subject", f"tool {t.name}"),
                    ),
                )
            )
    return hits
