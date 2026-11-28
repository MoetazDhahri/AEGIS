"""Policy validation (A-12). No LLM (R2).

Two checks:
- ``is_tightening(manifest, policy)`` (R17), measured against the MANIFEST: every name exists, every
  allowed destination/scope/package is one the manifest already declared, pins use the manifest's hashes,
  and no rule uses ``allow`` as its action (an allow-rule restricts nothing and could only hide a gate).
- ``narrowing_problems(template, candidate)``: an LLM refinement may only narrow the template it was given
  (same rules, same tools, destinations/scopes/packages subsets, actions never weaker) and rewrite
  rationales. Without this, an LLM could pass R17 by simply dropping the taint rule.
Both return plain-language problem lists; empty means valid.
"""

from __future__ import annotations

from aegis import ids
from aegis.contracts import (
    AgentManifest,
    ApprovalGateRule,
    Decision,
    DependencyRule,
    EgressAllowlistRule,
    Policy,
    PolicyRule,
    ScopeRule,
    TaintRule,
    Tool,
    ToolClass,
    ToolPinRule,
)

_STRICTNESS = {Decision.ALLOW: 0, Decision.REVIEW: 1, Decision.BLOCK: 2}


def _declared_ok(entry: str, declared: list[str]) -> bool:
    """Is allowing ``entry`` within what the tool declared? (exact, ``*``, or inside a declared ``*.domain``)."""
    e = entry.strip().lower()
    for d in (x.strip().lower() for x in declared):
        if d == "*" or d == e:
            return True
        if d.startswith("*.") and (e.endswith(d[1:]) or (e.startswith("*.") and e[1:].endswith(d[1:]))):
            return True
    return False


def policy_problems(manifest: AgentManifest, policy: Policy) -> list[str]:
    tools: dict[str, Tool] = {t.name: t for t in manifest.tools}
    problems: list[str] = []
    if policy.agent_id != manifest.agent_id:
        problems.append(f"policy is for agent {policy.agent_id}, not {manifest.agent_id}")
    if policy.policy_id != ids.policy_id(manifest.agent_id, policy.revision) or not 0 <= policy.revision <= 3:
        problems.append(f"policy id {policy.policy_id} does not match agent and revision 0-3")
    seen: set[str] = set()
    for rule in policy.rules:
        if not ids.RULE_ID_RE.fullmatch(rule.rule_id):
            problems.append(f"rule id {rule.rule_id} has the wrong format")
        if rule.rule_id in seen:
            problems.append(f"rule id {rule.rule_id} is used twice")
        seen.add(rule.rule_id)
        problems.extend(_rule_problems(rule, tools, manifest))
    return problems


def is_tightening(manifest: AgentManifest, policy: Policy) -> bool:
    return not policy_problems(manifest, policy)


def _rule_problems(rule: PolicyRule, tools: dict[str, Tool], manifest: AgentManifest) -> list[str]:
    rid = rule.rule_id
    out: list[str] = []

    def need_tool(name: str, egress: bool = False) -> Tool | None:
        t = tools.get(name)
        if t is None:
            out.append(f"{rid}: unknown tool {name}")
        elif egress and t.tool_class != ToolClass.EGRESS:
            out.append(f"{rid}: {name} is not an egress tool")
        return t

    if isinstance(rule, EgressAllowlistRule):
        if not rule.tools:
            out.append(f"{rid}: names no tools")
        for name in rule.tools:
            t = need_tool(name, egress=True)
            if t is None:
                continue
            for dest in rule.allowed_destinations:
                if not _declared_ok(dest, t.egress_destinations):
                    out.append(f"{rid}: {name} never declared destination {dest}")
    elif isinstance(rule, TaintRule):
        if not rule.egress_tools:
            out.append(f"{rid}: names no tools")
        for name in rule.egress_tools:
            need_tool(name, egress=True)
        if rule.action == Decision.ALLOW:
            out.append(f"{rid}: an allow action restricts nothing")
    elif isinstance(rule, ScopeRule):
        t = need_tool(rule.tool)
        if t is not None:
            declared = set(t.scopes) if t.scopes else set(manifest.granted_scopes)
            extra = sorted(set(rule.allowed_scopes) - declared)
            if extra:
                out.append(f"{rid}: {rule.tool} never had scopes {extra}")
    elif isinstance(rule, ApprovalGateRule):
        if not rule.tools:
            out.append(f"{rid}: names no tools")
        for name in rule.tools:
            need_tool(name)
        if rule.action == Decision.ALLOW:
            out.append(f"{rid}: an allow action restricts nothing")
    elif isinstance(rule, ToolPinRule):
        t = need_tool(rule.tool)
        if t is not None and t.definition_hash != rule.definition_hash:
            out.append(f"{rid}: pin for {rule.tool} does not use the hash approved in the manifest")
        if rule.on_change == Decision.ALLOW:
            out.append(f"{rid}: an allow action restricts nothing")
    elif isinstance(rule, DependencyRule):
        declared_deps = {d.name for d in manifest.dependencies}
        extra = sorted(set(rule.allowed) - declared_deps)
        if extra:
            out.append(f"{rid}: packages {extra} were never declared")
        if rule.min_age_days < 0:
            out.append(f"{rid}: minimum age cannot be negative")
    return out


def narrowing_problems(template: Policy, candidate: Policy) -> list[str]:
    """Problems if ``candidate`` is not a pure narrowing of ``template`` (rule by rule, same ids)."""
    problems: list[str] = []
    t_rules = {r.rule_id: r for r in template.rules}
    c_rules = {r.rule_id: r for r in candidate.rules}
    if set(t_rules) != set(c_rules):
        missing, added = sorted(set(t_rules) - set(c_rules)), sorted(set(c_rules) - set(t_rules))
        problems.append(f"rules must stay the same (missing {missing}, added {added})")
        return problems
    for rid, t in t_rules.items():
        c = c_rules[rid]
        if type(c) is not type(t):
            problems.append(f"{rid}: rule kind changed")
            continue
        if isinstance(t, EgressAllowlistRule) and isinstance(c, EgressAllowlistRule):
            if c.tools != t.tools:
                problems.append(f"{rid}: tool list changed")
            if not set(c.allowed_destinations) <= set(t.allowed_destinations):
                problems.append(f"{rid}: added destinations")
        elif isinstance(t, TaintRule) and isinstance(c, TaintRule):
            if c.egress_tools != t.egress_tools or c.trigger != t.trigger:
                problems.append(f"{rid}: tools or trigger changed")
            if _STRICTNESS[c.action] < _STRICTNESS[t.action]:
                problems.append(f"{rid}: action weakened")
        elif isinstance(t, ScopeRule) and isinstance(c, ScopeRule):
            if c.tool != t.tool or not set(c.allowed_scopes) <= set(t.allowed_scopes):
                problems.append(f"{rid}: tool changed or scopes added")
        elif isinstance(t, ApprovalGateRule) and isinstance(c, ApprovalGateRule):
            if c.tools != t.tools:
                problems.append(f"{rid}: tool list changed")
            if _STRICTNESS[c.action] < _STRICTNESS[t.action]:
                problems.append(f"{rid}: action weakened")
        elif isinstance(t, ToolPinRule) and isinstance(c, ToolPinRule):
            if (c.tool, c.definition_hash) != (t.tool, t.definition_hash):
                problems.append(f"{rid}: pin changed")
            if _STRICTNESS[c.on_change] < _STRICTNESS[t.on_change]:
                problems.append(f"{rid}: action weakened")
        elif isinstance(t, DependencyRule) and isinstance(c, DependencyRule):
            if not set(c.allowed) <= set(t.allowed):
                problems.append(f"{rid}: added packages")
            if c.min_age_days < t.min_age_days or (t.require_provenance and not c.require_provenance):
                problems.append(f"{rid}: age or provenance requirement weakened")
    return problems
