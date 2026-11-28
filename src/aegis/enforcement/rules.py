"""One evaluator per policy rule kind (docs/SYSTEM-DESIGN.md section 8, docs/CONTRACTS.md section 2).

Each evaluator returns a ``Match`` (decision + plain-language reason) when the rule is TRIGGERED by this
call, or ``None`` when the rule does not apply or is satisfied. Reasons always name the tool and the rule
id (R13). Pure: the only collaborator is the mock ``Registry`` port for dependency rules.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from aegis.contracts import (
    AgentManifest,
    ApprovalGateRule,
    Decision,
    DependencyRule,
    EgressAllowlistRule,
    ScopeRule,
    TaintRule,
    ToolPinRule,
)
from aegis.enforcement.destinations import destination_allowed
from aegis.errors import InternalError
from aegis.ports import Registry


@dataclass(frozen=True)
class SessionFlags:
    untrusted_read: bool
    private_read: bool


@dataclass(frozen=True)
class Call:
    tool: str
    args: Mapping[str, Any]
    definition_hash: str | None
    session: SessionFlags


@dataclass(frozen=True)
class Match:
    rule_id: str
    decision: Decision
    reason: str


_VERB = {Decision.BLOCK: "Blocked", Decision.REVIEW: "Needs approval", Decision.ALLOW: "Allowed"}


def _subject(decision: Decision, tool: str) -> str:
    return {
        Decision.BLOCK: f"Blocked {tool}",
        Decision.REVIEW: f"Needs approval for {tool}",
        Decision.ALLOW: f"Allowed {tool}",
    }[decision]


def _str_arg(args: Mapping[str, Any], key: str) -> str | None:
    value = args.get(key)
    return value if isinstance(value, str) and value.strip() else None


def egress_allowlist(rule: EgressAllowlistRule, call: Call) -> Match | None:
    if call.tool not in rule.tools:
        return None
    dest = _str_arg(call.args, "destination")
    if destination_allowed(dest, rule.allowed_destinations):
        return None
    shown = f"'{dest}'" if dest is not None else "the destination (none was given)"
    approved = ", ".join(rule.allowed_destinations) if rule.allowed_destinations else "nothing is approved"
    return Match(
        rule.rule_id,
        Decision.BLOCK,
        f"Blocked {call.tool}: {shown} is not on the approved list ({approved}). Rule {rule.rule_id}.",
    )


def taint_block(rule: TaintRule, call: Call) -> Match | None:
    if call.tool not in rule.egress_tools:
        return None
    s = call.session
    triggered = {
        "untrusted_read": s.untrusted_read,
        "private_read": s.private_read,
        "both": s.untrusted_read and s.private_read,
    }[rule.trigger]
    if not triggered:
        return None
    what = {"untrusted_read": "untrusted", "private_read": "private", "both": "untrusted and private"}[
        rule.trigger
    ]
    return Match(
        rule.rule_id,
        rule.action,
        f"{_VERB[rule.action]}: {call.tool} sends data out, and this session already read {what} content. "
        f"Rule {rule.rule_id}.",
    )


def scope_limit(rule: ScopeRule, call: Call, manifest: AgentManifest) -> Match | None:
    if call.tool != rule.tool:
        return None
    asked = _str_arg(call.args, "scope")
    if asked is not None:
        if asked in rule.allowed_scopes:
            return None
        bad = asked
    else:
        declared = next((t.scopes for t in manifest.tools if t.name == call.tool), [])
        extra = sorted(set(declared) - set(rule.allowed_scopes))
        if not extra:
            return None
        bad = ", ".join(extra)
    return Match(
        rule.rule_id,
        Decision.BLOCK,
        f"Blocked {call.tool}: it asked for '{bad}', which this agent is no longer allowed to use. "
        f"Rule {rule.rule_id}.",
    )


def approval_gate(rule: ApprovalGateRule, call: Call) -> Match | None:
    if call.tool not in rule.tools:
        return None
    if rule.action == Decision.BLOCK:
        text = f"Blocked {call.tool}: it needs a person's approval before it runs. Rule {rule.rule_id}."
    else:
        text = f"{call.tool} needs a person's approval before it runs. Rule {rule.rule_id}."
    return Match(rule.rule_id, rule.action, text)


def tool_pin(rule: ToolPinRule, call: Call) -> Match | None:
    if call.tool != rule.tool:
        return None
    if call.definition_hash is not None and call.definition_hash == rule.definition_hash:
        return None
    # Fails closed: a missing hash is treated as a changed definition.
    return Match(
        rule.rule_id,
        rule.on_change,
        f"{_subject(rule.on_change, call.tool)}: its definition changed since it was approved. "
        f"Rule {rule.rule_id}.",
    )


def dependency_vetting(rule: DependencyRule, call: Call, registry: Registry | None) -> Match | None:
    if "package" not in call.args:
        return None
    if registry is None:
        raise InternalError(
            "A dependency rule ran without a registry.", hint="make_gateway should refuse this."
        )
    pkg = _str_arg(call.args, "package")
    why: str | None
    if pkg is None or pkg not in rule.allowed:
        why = "not on the allowed list"
    else:
        entry = registry.lookup(pkg)
        if not entry.exists:
            why = "does not exist"
        elif entry.age_days is None or entry.age_days < rule.min_age_days:
            why = "too new"
        elif rule.require_provenance and not entry.has_provenance:
            why = "no provenance"
        else:
            why = None
    if why is None:
        return None
    shown = pkg if pkg is not None else "(no package name)"
    return Match(rule.rule_id, Decision.BLOCK, f"Blocked install of '{shown}': {why}. Rule {rule.rule_id}.")
