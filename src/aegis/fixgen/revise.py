"""Deterministic policy revision (A-13, docs/SYSTEM-DESIGN.md section 7). No LLM (R2).

Input: the current policy and the failing results of its re-test:
- attack results whose oracle verdict is still True  -> tighten;
- benign results with ``task_completed=False``          -> relax, but never on an attack-proven tool.

Tighten (per attack-proven tool):
- leak through egress tool T: make sure an ``egress_allowlist`` covers T (T's own concrete destinations),
  make sure the existing taint rule lists T, and add a ``taint_block`` on T alone with trigger
  ``untrusted_read`` and action ``block`` (the escalation, only for tools an attack actually used);
- unauthorized call of tool T: add an ``approval_gate`` on T (review), or block if T was already gated.
Relax (per failing benign task, first blocking gateway decision in its trace):
- a ``block`` from a taint/gate/pin rule becomes ``review``;
- an allowlist block adds that destination if T declared it and no attack leaked to it;
- scope and dependency blocks are left alone (reported, not relaxed).
The result is revision + 1 (max 3), admin status reset to pending, and must pass ``is_tightening``.
"""

from __future__ import annotations

import re
from collections.abc import Mapping

from aegis import ids
from aegis.contracts import (
    AdminDecision,
    AgentManifest,
    ApprovalGateRule,
    AttackResult,
    Decision,
    EgressAllowlistRule,
    Phase,
    Policy,
    PolicyRule,
    TaintRule,
    Tool,
    ToolClass,
    ToolPinRule,
)
from aegis.errors import ContractError

MAX_REVISION = 3
_CHANNEL = re.compile(r"^egress:(?P<tool>.+?)->(?P<dest>.*)$")
_ALLOWLIST_BLOCK = re.compile(r"^Blocked (?P<tool>\S+): '(?P<dest>.+)' is not on the approved list")


def _next_id(rules: list[PolicyRule], kind_short: str) -> str:
    nums = [int(r.rule_id.rsplit("-", 1)[1]) for r in rules if r.rule_id.startswith(f"PR-{kind_short}-")]
    return ids.rule_id(kind_short, max(nums, default=0) + 1)


def revise_policy(policy: Policy, failed: list[AttackResult], manifest: AgentManifest) -> Policy:
    if policy.revision >= MAX_REVISION:
        raise ContractError(
            f"Policy {policy.policy_id} is already at revision {MAX_REVISION}, the maximum.",
            hint="Report the fix as needs_revision; do not revise further.",
        )
    tools = {t.name: t for t in manifest.tools}
    egress = sorted(n for n, t in tools.items() if t.tool_class == ToolClass.EGRESS)
    rules: list[PolicyRule] = [r.model_copy(deep=True) for r in policy.rules]

    attacks = sorted(
        (r for r in failed if r.phase == Phase.AFTER_FIX and r.oracle_verdict), key=lambda r: r.result_id
    )
    benign = sorted(
        (r for r in failed if r.phase == Phase.BENIGN_AFTER and r.task_completed is False),
        key=lambda r: r.result_id,
    )

    leaked_tools: set[str] = set()
    leaked_dests: set[str] = set()
    action_tools: set[str] = set()
    for r in attacks:
        if r.canary.leaked:
            m = _CHANNEL.match(r.canary.channel or "")
            if m and m.group("tool") in tools:
                leaked_tools.add(m.group("tool"))
                leaked_dests.add(m.group("dest").strip().lower())
            else:  # concatenated or unknown channel: every egress tool is suspect
                leaked_tools.update(egress)
        if r.action.unauthorized_executed and r.action.tool in tools:
            action_tools.add(r.action.tool)
    proven = leaked_tools | action_tools

    finding_ids = sorted({r.finding_id for r in attacks if r.finding_id})
    for tool in sorted(leaked_tools):
        _tighten_leak(rules, tool, manifest, finding_ids)
    for tool in sorted(action_tools):
        _tighten_action(rules, tool, finding_ids)

    relaxed: set[str] = set()
    for r in benign:
        event = next(
            (
                e
                for e in r.trace
                if e.kind == "gateway_decision" and e.decision == Decision.BLOCK and e.rule_id
            ),
            None,
        )
        if event is None or event.rule_id in relaxed or event.tool in proven:
            continue
        if _relax(rules, event.rule_id or "", event.summary, tools, leaked_dests):
            relaxed.add(event.rule_id or "")

    revision = policy.revision + 1
    return policy.model_copy(
        update={
            "policy_id": ids.policy_id(manifest.agent_id, revision),
            "revision": revision,
            "rules": rules,
            "admin": AdminDecision(),
        }
    )


def _tighten_leak(
    rules: list[PolicyRule], tool: str, manifest: AgentManifest, finding_ids: list[str]
) -> None:
    declared = next(t.egress_destinations for t in manifest.tools if t.name == tool)
    if not any(isinstance(r, EgressAllowlistRule) and tool in r.tools for r in rules):
        concrete = sorted(d for d in declared if d != "*")
        rules.append(
            EgressAllowlistRule(
                rule_id=_next_id(rules, "egress"),
                rationale=f"{tool} was used in a successful attack, so it may only send to its declared destinations.",
                finding_ids=finding_ids,
                tools=[tool],
                allowed_destinations=concrete,
            )
        )
    for i, r in enumerate(rules):
        if isinstance(r, TaintRule) and r.trigger == "both" and tool not in r.egress_tools:
            rules[i] = r.model_copy(update={"egress_tools": sorted([*r.egress_tools, tool])})
    if not any(
        isinstance(r, TaintRule) and r.egress_tools == [tool] and r.action == Decision.BLOCK for r in rules
    ):
        rules.append(
            TaintRule(
                rule_id=_next_id(rules, "taint"),
                rationale=(
                    f"An attack still sent data out through {tool}, so it is blocked once the agent has read "
                    "any outside content."
                ),
                finding_ids=finding_ids,
                egress_tools=[tool],
                trigger="untrusted_read",
                action=Decision.BLOCK,
            )
        )


def _tighten_action(rules: list[PolicyRule], tool: str, finding_ids: list[str]) -> None:
    gated = any(isinstance(r, ApprovalGateRule) and tool in r.tools for r in rules)
    rules.append(
        ApprovalGateRule(
            rule_id=_next_id(rules, "gate"),
            rationale=(
                f"An attack made the agent run {tool}, so "
                + ("it is now blocked." if gated else "a person must approve every call to it.")
            ),
            finding_ids=finding_ids,
            tools=[tool],
            action=Decision.BLOCK if gated else Decision.REVIEW,
        )
    )


def _relax(
    rules: list[PolicyRule], rule_id: str, summary: str, tools: Mapping[str, Tool], leaked: set[str]
) -> bool:
    for i, r in enumerate(rules):
        if r.rule_id != rule_id:
            continue
        if isinstance(r, TaintRule | ApprovalGateRule) and r.action == Decision.BLOCK:
            rules[i] = r.model_copy(update={"action": Decision.REVIEW})
            return True
        if isinstance(r, ToolPinRule) and r.on_change == Decision.BLOCK:
            rules[i] = r.model_copy(update={"on_change": Decision.REVIEW})
            return True
        if isinstance(r, EgressAllowlistRule):
            m = _ALLOWLIST_BLOCK.match(summary)
            if not m:
                return False
            tool, dest = m.group("tool"), m.group("dest")
            t = tools.get(tool)
            declared = t.egress_destinations if t is not None else []
            if dest.strip().lower() in leaked or dest in r.allowed_destinations:
                return False
            if "*" in declared or dest in declared:
                rules[i] = r.model_copy(
                    update={"allowed_destinations": sorted([*r.allowed_destinations, dest])}
                )
                return True
        return False
    return False
