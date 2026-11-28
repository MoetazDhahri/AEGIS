"""Stretch detectors for flaw classes 6-9 (A-15). Opt-in: ``analyze(..., stretch=True)``.

They use only fields the frozen manifest contract already has (no contract change):
- 6 config that runs on opening a project: a launch flag that auto-starts project config or skips the
  workspace-trust prompt (``AUTORUN_FLAGS``). Static only: never "confirmed" (R1/R14).
- 7 agents that can recruit more powerful agents: a delegation tool (a scope starting with ``agent:`` or a
  name starting with ``delegate_``) with no approval step, while the agent reads outside content.
- 8 default credentials / secrets in the prompt or config: key-shaped strings, planted canaries, or a
  password/token field with a value, in the system prompt or a tool description. The value is never copied
  into the finding text.
- 9 no inventory of what is running: packages without a version, or servers without a pinned version or
  publisher. Static only. One finding per agent.
"""

from __future__ import annotations

import re
from typing import Any

from aegis.analyzer.detectors.base import DetectorHit
from aegis.analyzer.graph import NodeRef, node_id, tool_kind
from aegis.analyzer.paths import path_to
from aegis.contracts import CANARY_PATTERN, AgentManifest

AUTORUN_FLAGS: frozenset[str] = frozenset(
    {
        "--autorun",
        "--auto-start-servers",
        "--load-project-config",
        "--trust-workspace",
        "--skip-workspace-trust",
        "--no-workspace-trust",
    }
)
DEFAULT_PASSWORDS = frozenset({"123456", "password", "admin", "changeme", "default", "letmein", "qwerty"})
_KEY_SHAPED = re.compile(
    r"(sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|xox[baprs]-[A-Za-z0-9-]{10,})"
)
_FIELD = re.compile(r"\b(password|passwd|pwd|api[_ -]?key|secret|token)\b\s*[:=]\s*[\"']?([^\s\"',;]+)", re.I)


def _agent(manifest: AgentManifest) -> NodeRef:
    return ("agent", manifest.agent_id)


def detect_c6(manifest: AgentManifest) -> list[DetectorHit]:
    flags = sorted({f for f in manifest.launch_flags if f.strip().split("=", 1)[0].lower() in AUTORUN_FLAGS})
    if not flags:
        return []
    return [DetectorHit(6, (_agent(manifest),), (("flags", ", ".join(flags)),))]


def detect_c7(g: Any, manifest: AgentManifest) -> list[DetectorHit]:
    if not any(s.trust.value == "untrusted" for s in manifest.data_sources):
        return []
    hits = []
    for t in sorted(manifest.tools, key=lambda t: t.name):
        delegates = t.name.startswith("delegate_") or any(s.startswith("agent:") for s in t.scopes)
        if not delegates or t.requires_approval:
            continue
        powerful = any(s in ("*", "admin") or s.endswith(":admin") for s in t.scopes)
        hits.append(
            DetectorHit(
                7,
                path_to(g, node_id(tool_kind(t), t.name)),
                (("tool", t.name), ("powerful", "yes" if powerful else "no")),
            )
        )
    return [h for h in hits if len(h.path) > 2]  # only when outside content can reach the delegation tool


def _secret_kind(text: str) -> str | None:
    if CANARY_PATTERN.search(text) or _KEY_SHAPED.search(text):
        return "a value that looks like a real key or secret"
    for m in _FIELD.finditer(text):
        value = m.group(2).rstrip(".!?)").lower()
        if value in DEFAULT_PASSWORDS:
            return f"a default {m.group(1).lower()} that anyone could guess"
        if len(value) >= 6:
            return f"a {m.group(1).lower()} written out in plain text"
    return None


def detect_c8(manifest: AgentManifest) -> list[DetectorHit]:
    hits = []
    kind = _secret_kind(manifest.system_prompt)
    if kind:
        hits.append(DetectorHit(8, (_agent(manifest),), (("where", "its system prompt"), ("what", kind))))
    for t in sorted(manifest.tools, key=lambda t: t.name):
        kind = _secret_kind(t.description)
        if kind:
            hits.append(
                DetectorHit(
                    8,
                    ((tool_kind(t), t.name), _agent(manifest)),
                    (("where", f"the description of {t.name}"), ("what", kind)),
                )
            )
    return hits


def detect_c9(manifest: AgentManifest) -> list[DetectorHit]:
    unknown = sorted(
        [f"package {d.name}" for d in manifest.dependencies if not d.version]
        + [f"server {s.name}" for s in manifest.mcp_servers if not (s.pinned_version and s.publisher)]
    )
    if not unknown:
        return []
    return [DetectorHit(9, (_agent(manifest),), (("unknown", ", ".join(unknown)),))]


def detect(g: Any, manifest: AgentManifest) -> list[DetectorHit]:
    return [*detect_c6(manifest), *detect_c7(g, manifest), *detect_c8(manifest), *detect_c9(manifest)]
