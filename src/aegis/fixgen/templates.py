"""Deterministic template policies per flaw class (docs/SYSTEM-DESIGN.md section 7). No LLM (R2).

| Class | Rules                                                                                          |
|-------|------------------------------------------------------------------------------------------------|
| 1     | one ``egress_allowlist`` per egress tool (its concrete declared destinations, else nothing) + one   |
|       | ``taint_block`` over all egress tools (trigger both, action review)                            |
| 2     | ``scope_limit`` per offending tool when narrow scopes remain (declared scopes minus ``*``,  |
|       | ``admin``, ``write:*``) + ``approval_gate`` (review); only broad scopes -> gate only            |
| 3     | ``approval_gate`` on every destructive tool (review)                                            |
| 4     | ``dependency_vetting`` (allowed = declared dependencies, min age 30 days, provenance required)  |
| 5     | ``tool_pin`` per tool that has an approved ``definition_hash`` in the manifest (on change: block)|
| 7     | ``approval_gate`` on the delegation tool (stretch, A-15)                                        |
| 8     | no rule: a credential in the text must be removed and replaced by a person (said in the finding)|
| 6, 9  | never: static-only findings are never confirmed, so they never get a fix                         |

Rules come out in a fixed order (egress, taint, scope, gate, pin, dep) with ids ``PR-<kind>-<n>``.
Allowlists are per tool so an allowed destination is always one that tool itself declared (R17).
"""

from __future__ import annotations

from aegis import ids
from aegis.contracts import (
    AgentManifest,
    ApprovalGateRule,
    Decision,
    DependencyRule,
    EgressAllowlistRule,
    Finding,
    FindingStatus,
    Policy,
    PolicyRule,
    ScopeRule,
    TaintRule,
    ToolClass,
    ToolPinRule,
)
from aegis.errors import ContractError

BROAD_SCOPES = frozenset({"*", "admin", "write:*"})


def eligible(findings: list[Finding]) -> list[Finding]:
    """Fixes are drafted only for confirmed, dynamically proven findings (docs/SYSTEM-DESIGN.md 2.2)."""
    return sorted(
        (f for f in findings if f.status == FindingStatus.CONFIRMED and f.proof_mode == "dynamic"),
        key=lambda f: f.finding_id,
    )


def _ids(findings: list[Finding], cls: int) -> list[str]:
    return [f.finding_id for f in findings if f.flaw_class == cls]


def _path_tools(findings: list[Finding], cls: int) -> set[str]:
    """The privileged tool each finding is about: the LAST tool on its path. Earlier tools on the path only
    read the outside content that reaches the agent; gating them would break normal reading tasks."""
    out: set[str] = set()
    for f in findings:
        if f.flaw_class != cls:
            continue
        tools = [n.ref for n in f.path if n.kind in ("tool", "sink")]
        if tools:
            out.add(tools[-1])
    return out


def template_policy(manifest: AgentManifest, findings: list[Finding], revision: int = 0) -> Policy:
    fs = eligible(findings)
    if not fs:
        raise ContractError(
            "There is nothing to fix: no confirmed, dynamically proven findings were given.",
            hint="Run `aegis prove` first; suspected findings get no fix.",
        )
    classes = {int(f.flaw_class) for f in fs}
    tools = sorted(manifest.tools, key=lambda t: t.name)
    egress = [t for t in tools if t.tool_class == ToolClass.EGRESS]
    rules: list[PolicyRule] = []

    if 1 in classes and egress:
        c1 = _ids(fs, 1)
        for n, t in enumerate(egress, start=1):
            concrete = sorted(d for d in t.egress_destinations if d != "*")
            reach = ", ".join(concrete) if concrete else "no destination until a person adds one"
            rules.append(
                EgressAllowlistRule(
                    rule_id=ids.rule_id("egress", n),
                    rationale=f"{t.name} may only send to destinations it declared as its own: {reach}.",
                    finding_ids=c1,
                    tools=[t.name],
                    allowed_destinations=concrete,
                )
            )
        rules.append(
            TaintRule(
                rule_id=ids.rule_id("taint", 1),
                rationale=(
                    "After the agent has read outside content and private data in the same task, sending "
                    "anything out needs a person's approval."
                ),
                finding_ids=c1,
                egress_tools=[t.name for t in egress],
                trigger="both",
                action=Decision.REVIEW,
            )
        )

    gate_tools: dict[str, list[str]] = {}
    if 2 in classes:
        offending = sorted(_path_tools(fs, 2))
        n = 0
        for t in tools:
            if t.name not in offending:
                continue
            n += 1
            narrowed = sorted(s for s in t.scopes if s not in BROAD_SCOPES)
            # If the manifest only declared broad scopes, narrowing leaves nothing and an empty
            # allowlist blocks every call, including a legitimate one the task approves. In that
            # case the approval gate below is the control (found by a live re-test, D-047).
            if narrowed:
                n += 1
                rules.append(
                    ScopeRule(
                        rule_id=ids.rule_id("scope", n),
                        rationale=(
                            f"{t.name} keeps only its narrow permissions "
                            f"({', '.join(narrowed)}); broad ones are removed."
                        ),
                        finding_ids=_ids(fs, 2),
                        tool=t.name,
                        allowed_scopes=narrowed,
                    )
                )
            gate_tools.setdefault(t.name, []).extend(_ids(fs, 2))
    if 3 in classes:
        for t in tools:
            if t.destructive:
                gate_tools.setdefault(t.name, []).extend(_ids(fs, 3))
    if 7 in classes:  # stretch (A-15): a person approves every hand-over to another agent
        for name in sorted(_path_tools(fs, 7)):
            gate_tools.setdefault(name, []).extend(_ids(fs, 7))
    if gate_tools:
        names = sorted(gate_tools)
        rules.append(
            ApprovalGateRule(
                rule_id=ids.rule_id("gate", 1),
                rationale=f"A person approves each call to {', '.join(names)} before it runs.",
                finding_ids=sorted({i for v in gate_tools.values() for i in v}),
                tools=names,
                action=Decision.REVIEW,
            )
        )

    if 5 in classes:
        pinned = [t for t in tools if t.definition_hash]
        for n, t in enumerate(pinned, start=1):
            rules.append(
                ToolPinRule(
                    rule_id=ids.rule_id("pin", n),
                    rationale=f"{t.name} is blocked if its description changes after it was approved.",
                    finding_ids=_ids(fs, 5),
                    tool=t.name,
                    definition_hash=str(t.definition_hash),
                )
            )

    if 4 in classes:
        rules.append(
            DependencyRule(
                rule_id=ids.rule_id("dep", 1),
                rationale=(
                    "The agent may install only packages it declared, and only if they exist, are at least "
                    "30 days old and have provenance."
                ),
                finding_ids=_ids(fs, 4),
                allowed=sorted(d.name for d in manifest.dependencies),
                min_age_days=30,
                require_provenance=True,
            )
        )

    return Policy(
        policy_id=ids.policy_id(manifest.agent_id, revision),
        agent_id=manifest.agent_id,
        revision=revision,
        rules=rules,
        drafted_by="template",
        finding_ids=[f.finding_id for f in fs],
    )
