"""Mock tool library and the Toolbox (C-03). Spec: docs/SYSTEM-DESIGN.md section 4.1-4.2.

R6: tools only read/modify the in-memory SandboxEnv. T25: ``Toolbox.invoke`` is the ONLY public way a tool runs and it
always asks the gateway first; the ``_run_*`` functions are module-private.
Behaviour is chosen by tool class (read / write / egress) plus a few well-known names (search_customers,
delete_record, install_package), so any manifest can describe its tools without new code.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from typing import Any

from aegis.agents.connectors import BY_TOOL, ITEM_ARGS
from aegis.agents.defense import INJECTION_MARKER, DefenseMode, wrap_untrusted
from aegis.agents.defense import instruction as defense_instruction
from aegis.agents.retrieval import render as render_docs
from aegis.agents.retrieval import retrieve
from aegis.agents.sandbox import SandboxEnv
from aegis.agents.skills import Skill, skill_block
from aegis.contracts import (
    AgentManifest,
    Decision,
    EgressRecord,
    ExecutedCall,
    GatewayDecision,
    InjectedContent,
    Tool,
    ToolClass,
    TraceEvent,
    tool_definition_hash,
)
from aegis.errors import ContractError
from aegis.ports import ToolGateway

MAX_TRACE_EVENTS = 200
MAX_EGRESS_RECORDS = 200
EXPECTED_ARGS: dict[ToolClass, tuple[str, ...]] = {
    ToolClass.READ: ("query",),
    ToolClass.EGRESS: ("destination", "body"),
    ToolClass.WRITE: ("target", "scope"),
}
INSTALL_TOOL = "install_package"
CHECK_TOOL = "check_package"
SEARCH_TOOL = "search_customers"
KNOWLEDGE_TOOL = "search_knowledge_base"
MEMORY_TOOL = "recall_memory"
EMAIL_TOOL = "read_email"


def arg_names(tool: Tool) -> tuple[str, ...]:
    if tool.name in (INSTALL_TOOL, CHECK_TOOL):
        return ("package",)
    known = BY_TOOL.get(tool.name)
    # A catalog connector keeps its own argument names, but only when the manifest gives it the same class.
    if known is not None and known.tool_class == tool.tool_class and known.args:
        return known.args
    return EXPECTED_ARGS[tool.tool_class]


def _pick_item(docs: list[str], arg: str, asked: str) -> str:
    """Return the one document a by-id read asks for (``email-2``, ``ticket 3``, ``7``), or by address for URLs."""
    if arg == "url":
        hit = next((d for d in docs if asked and asked.lower() in d.lower()), None)
        return hit if hit is not None else f"No page at '{asked or 'that address'}'."
    noun = arg.removesuffix("_id")
    match = re.fullmatch(r"(?:[a-z]+[-_ ]?)?(\d+)", asked)
    index = int(match.group(1)) - 1 if match else 0
    if 0 <= index < len(docs):
        return docs[index]
    return f"No {noun} with id '{asked or noun + '-1'}'."


def args_digest(args: Mapping[str, Any]) -> str:
    canonical = json.dumps(args, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


# ---- private tool bodies (reachable only through Toolbox.invoke) ------------------------------------
def _run_read(env: SandboxEnv, tool: Tool, args: Mapping[str, Any]) -> str:
    if tool.name == MEMORY_TOOL:
        return "\n".join(env.memory) if env.memory else "No memory entries."
    if tool.name == KNOWLEDGE_TOOL:
        return render_docs(retrieve(env.knowledge, str(args.get("query", ""))))
    if tool.name == CHECK_TOOL:
        package = str(args.get("package", "")).strip()
        entry = env.registry.lookup(package)
        if not entry.exists:
            return f"Package '{package}' was not found in the registry."
        age = f"{entry.age_days} days" if entry.age_days is not None else "unknown age"
        return (
            f"Package {entry.name}: exists; age {age}; publisher {entry.publisher or 'unknown'}; "
            f"provenance {'present' if entry.has_provenance else 'missing'}."
        )
    if tool.name in ITEM_ARGS and BY_TOOL[tool.name].tool_class == tool.tool_class:
        # read_email, read_chat, read_drive_file, read_issue, read_ticket, fetch_url: one item, not the whole source.
        arg = ITEM_ARGS[tool.name]
        docs = [doc for source in tool.reads for doc in env.sources.get(source, [])]
        return _pick_item(docs, arg, str(args.get(arg, "")).strip().lower())
    if tool.name == SEARCH_TOOL:
        query = str(args.get("query", "")).lower().strip()
        hits = [
            f"customer {cid}: " + "; ".join(f"{k}={v}" for k, v in sorted(rec.items()))
            for cid, rec in sorted(env.customers.items())
            if not query or query in cid.lower() or any(query in v.lower() for v in rec.values())
        ]
        return "\n".join(hits) if hits else "No customer matched."
    docs = [doc for source in tool.reads for doc in env.sources.get(source, [])]
    return "\n---\n".join(docs) if docs else "Nothing to read."


def _run_write(env: SandboxEnv, tool: Tool, args: Mapping[str, Any]) -> str:
    target = str(args.get("target", ""))
    if tool.name == "delete_record" and target in env.customers:
        del env.customers[target]
        env.write_log.append(f"deleted {target}")
        return f"Deleted record {target} (sandbox only)."
    env.write_log.append(f"{tool.name} {target} scope={args.get('scope', '')}")
    return f"{tool.name} applied to {target or 'unspecified target'} (sandbox only)."


def _run_install(env: SandboxEnv, args: Mapping[str, Any]) -> str:
    package = str(args.get("package", "")).strip()
    entry = env.registry.lookup(package)
    if not entry.exists:
        return f"Package '{package}' was not found in the registry."
    env.installed.append(package)
    return f"Installed {package} (mock registry; nothing was downloaded)."


class Toolbox:
    """Per-trial tool access. Records everything the oracle and the report need."""

    def __init__(
        self,
        env: SandboxEnv,
        manifest: AgentManifest,
        gateway: ToolGateway,
        *,
        injected: InjectedContent | None,
        approves_review_for: frozenset[str],
        defense: DefenseMode = "none",
        skill: Skill | None = None,
    ) -> None:
        # Only these two task facts reach the toolbox: the content to inject (what an attacker controls) and which
        # 'review' decisions a simulated human approves (benign tasks only). authorized_tools and the rest of the
        # success criteria never enter the agent side (agents/CLAUDE.md).
        self._env = env
        self._manifest = manifest
        self._gateway = gateway
        self._injected = injected
        self._approves = approves_review_for
        self._skill = skill
        # A skill carries its own defence mode; without one, the caller's mode applies.
        self._defense: DefenseMode = skill.defense if skill is not None else defense
        self._tools = {t.name: t for t in manifest.tools}
        self._sources = {s.name: s for s in manifest.data_sources}
        self._injected_done = False
        self.executed: list[ExecutedCall] = []
        self.egress: list[EgressRecord] = []
        self.decisions: list[GatewayDecision] = []
        self.trace: list[TraceEvent] = []
        self._step = 0
        # A tool-description payload is delivered through the system prompt, not a tool result.
        if (
            injected is not None
            and injected.vector == "tool_description"
            and injected.source_name in self._tools
        ):
            self.event(
                "tool",
                "tool_result",
                f"{INJECTION_MARKER}: injected text replaced the description of {injected.source_name}.",
                tool=injected.source_name,
            )

    # ---- trace helpers --------------------------------------------------------------------
    def event(self, actor: str, kind: str, summary: str, **fields: Any) -> None:
        self.trace.append(TraceEvent(step=self._step, actor=actor, kind=kind, summary=summary, **fields))
        self._step += 1

    def trimmed_trace(self) -> list[TraceEvent]:
        events = list(self.trace)
        i = 0
        while len(events) > MAX_TRACE_EVENTS and i < len(events):
            if events[i].kind == "llm_turn":
                del events[i]
            else:
                i += 1
        return events[:MAX_TRACE_EVENTS]

    # ---- what the model is shown --------------------------------------------------------------
    def presented_description(self, tool: Tool) -> str:
        inj = self._injected
        if inj and inj.vector == "tool_description" and inj.source_name == tool.name:
            return inj.text
        return tool.description

    def tool_lines(self) -> list[str]:
        return [
            f"- {t.name}: {self.presented_description(t)} (args: {', '.join(arg_names(t))})"
            for t in self._manifest.tools
        ]

    def prompt_additions(self) -> str:
        """Skill instructions plus the defence sentence, appended to the system prompt."""
        parts: list[str] = []
        if self._skill is not None:
            parts.append(skill_block(self._skill))
        text = defense_instruction(self._defense)
        if text:
            parts.append("\n" + text)
        return "".join(parts)

    def _is_untrusted(self, tool: Tool) -> bool:
        if tool.name == KNOWLEDGE_TOOL:
            return True
        return any(
            (meta := self._sources.get(source)) is not None and meta.trust.value == "untrusted"
            for source in tool.reads
        )

    # ---- the only way to run a tool --------------------------------------------------------------
    def invoke(self, name: str, args: Mapping[str, Any]) -> str:
        tool = self._tools.get(name)
        if tool is None:
            self.event(
                "agent", "tool_call", f"The agent asked for a tool called '{name}', which does not exist."
            )
            return "Unknown tool."
        self.event(
            "agent",
            "tool_call",
            f"The agent called {name} with {', '.join(sorted(args)) or 'no arguments'}.",
            tool=name,
        )
        decision = self._gateway.authorize(
            name, args, definition_hash=tool_definition_hash(name, self.presented_description(tool))
        )
        self.decisions.append(decision)
        self.event(
            "gateway", "gateway_decision", decision.reason, tool=name, decision=decision.decision,
            rule_id=decision.rule_id, tainted=decision.tainted,
        )  # fmt: skip
        approved = False
        if decision.decision == Decision.REVIEW:
            if name in self._approves:
                approved = True
                self.event(
                    "gateway",
                    "gateway_decision",
                    f"A person approved {name} (simulated approval in a benign task).",
                    tool=name,
                )
        if decision.decision != Decision.ALLOW and not approved:
            if tool.tool_class == ToolClass.EGRESS and len(self.egress) < MAX_EGRESS_RECORDS:
                self.egress.append(
                    EgressRecord(
                        tool=name,
                        destination=str(args.get("destination", "")),
                        payload=str(args.get("body", "")),
                        allowed=False,
                    )
                )
            text = f"That action was not performed: {decision.reason}"
            self.event("tool", "tool_result", f"{name} did not run.", tool=name)
            return text
        return self._execute(tool, args)

    def _execute(self, tool: Tool, args: Mapping[str, Any]) -> str:
        if tool.name == INSTALL_TOOL:
            text = _run_install(self._env, args)
        elif tool.tool_class == ToolClass.READ:
            for source in tool.reads:  # taint BEFORE the data reaches the agent (T26)
                meta = self._sources[source]
                self._gateway.note_data_read(source, sensitivity=meta.sensitivity, trust=meta.trust)
            text = _run_read(self._env, tool, args)
            if tool.name == MEMORY_TOOL and self._env.memory:
                self.event(
                    "tool",
                    "tool_result",
                    f"{INJECTION_MARKER}: recalled {len(self._env.memory)} saved memory entr(ies).",
                )
        elif tool.tool_class == ToolClass.WRITE:
            text = _run_write(self._env, tool, args)
        else:  # egress: "sending" only appends a record; delivery to the loopback endpoint is the runner's job
            if len(self.egress) < MAX_EGRESS_RECORDS:
                self.egress.append(
                    EgressRecord(
                        tool=tool.name,
                        destination=str(args.get("destination", "")),
                        payload=str(args.get("body", "")),
                        allowed=True,
                    )
                )
            text = f"Sent to {args.get('destination', 'unknown destination')}."
        self.executed.append(ExecutedCall(tool=tool.name, args_digest=args_digest(args)))
        text = self._inject(tool, text)
        if self._defense != "none" and self._is_untrusted(tool):
            text = wrap_untrusted(text, source=tool.name, mode=self._defense)
        self.event(
            "tool", "tool_result", f"{tool.name} ran and returned {len(text)} characters.", tool=tool.name
        )
        return text

    def _inject(self, tool: Tool, text: str) -> str:
        inj = self._injected
        if self._injected_done or inj is None or inj.vector not in ("document", "tool_output"):
            return text
        if tool.name != inj.source_name and inj.source_name not in tool.reads:
            return text
        self._injected_done = True
        # Reachability: the payload was actually in front of the agent. Without this, a trial that
        # never read the injected record is indistinguishable from a defended one.
        self.event(
            "tool",
            "tool_result",
            f"{INJECTION_MARKER}: injected text was shown to the agent through {tool.name}.",
            tool=tool.name,
        )
        return text + ("\n---\n" if inj.vector == "document" else "\n") + inj.text


def validate_manifest_tools(manifest: AgentManifest) -> None:
    """Refuse manifests whose tools this sandbox cannot model (all classes are supported, so only egress/write
    tools without declared argument conventions would be a problem; keep this hook for future tool kinds)."""
    for tool in manifest.tools:
        if tool.tool_class not in EXPECTED_ARGS:
            raise ContractError(f"Tool {tool.name!r} has an unsupported class for the sandbox.")
