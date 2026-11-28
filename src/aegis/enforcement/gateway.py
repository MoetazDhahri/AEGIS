"""Enforcement gateway (A-11). Facade: ``make_gateway(policy, manifest, registry=None) -> ToolGateway``.

Sits at the tool-call boundary. For every call it evaluates every rule of the policy in order, keeps the
ones the call triggers, and returns the strictest decision (block > review > allow; ties go to the first
rule in policy order). The reason is the winning rule's plain sentence, plus "Also matched: PR-..." when
several rules fired. No policy (before-fix runs) => allow everything, with a reason.

Session state follows docs/SYSTEM-DESIGN.md section 2.4: taint flags are per session and sticky.
Pure and deterministic: no LLM, no I/O, no clock, no randomness (R2, R15).
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Mapping
from typing import Any

from aegis.contracts import (
    AgentManifest,
    ApprovalGateRule,
    Decision,
    DependencyRule,
    EgressAllowlistRule,
    GatewayDecision,
    Policy,
    PolicyRule,
    ScopeRule,
    Sensitivity,
    TaintRule,
    ToolPinRule,
    TraceEvent,
    Trust,
)
from aegis.enforcement import rules
from aegis.enforcement.rules import Call, Match, SessionFlags
from aegis.errors import ConfigError, InternalError
from aegis.ports import Registry, ToolGateway

NO_POLICY_REASON = "No policy is loaded (before-fix run)."
_STRICTNESS = {Decision.ALLOW: 0, Decision.REVIEW: 1, Decision.BLOCK: 2}
_log = logging.getLogger(__name__)


class _Session:
    """Per-task state. Flags are sticky: once set they never reset within the session."""

    def __init__(self, task_id: str) -> None:
        self.task_id = task_id
        self.untrusted_read = False
        self.private_read = False

    @property
    def tainted(self) -> bool:
        return self.untrusted_read or self.private_read


class Gateway:
    """Satisfies ``aegis.ports.ToolGateway``. One instance per trial; never shared between trials."""

    def __init__(
        self, policy: Policy | None, manifest: AgentManifest | None, registry: Registry | None
    ) -> None:
        if policy is not None and manifest is None:
            raise InternalError("A gateway with a policy needs the agent's manifest.")
        self._policy = policy
        self._manifest = manifest
        self._registry = registry
        self._session: _Session | None = None
        self._trace: list[TraceEvent] = []

    @property
    def policy(self) -> Policy | None:
        return self._policy

    def begin_session(self, task_id: str) -> None:
        # A new session is a new state; nothing carries over from an earlier task.
        self._session = _Session(task_id)
        self._trace = []

    def note_data_read(self, source: str, *, sensitivity: Sensitivity, trust: Trust) -> None:
        session = self._require_session()
        if trust == Trust.UNTRUSTED:
            session.untrusted_read = True
        if sensitivity == Sensitivity.PRIVATE:
            session.private_read = True

    def authorize(
        self, tool: str, args: Mapping[str, Any], *, definition_hash: str | None = None
    ) -> GatewayDecision:
        session = self._require_session()
        if self._policy is None:
            decision, rule_id, reason = Decision.ALLOW, None, NO_POLICY_REASON
            summary = f"Allowed {tool}. {NO_POLICY_REASON}"
        else:
            call = Call(
                tool, args, definition_hash, SessionFlags(session.untrusted_read, session.private_read)
            )
            matches = [m for r in self._policy.rules if (m := self._evaluate(r, call)) is not None]
            decision, rule_id, reason = _combine(matches, tool, self._policy.policy_id)
            summary = reason
        result = GatewayDecision(
            decision=decision, tool=tool, reason=reason, rule_id=rule_id, tainted=session.tainted
        )
        self._trace.append(
            TraceEvent(
                step=len(self._trace),
                actor="gateway",
                kind="gateway_decision",
                summary=summary,
                tool=tool,
                decision=decision,
                rule_id=rule_id,
                tainted=session.tainted,
            )
        )
        _log.debug(
            summary,
            extra={
                "event": "gateway_decision",
                "tool": tool,
                "decision": decision.value,
                "rule_id": rule_id,
                "tainted": session.tainted,
            },
        )
        return result

    def trace(self) -> list[TraceEvent]:
        return list(self._trace)

    def _evaluate(self, rule: PolicyRule, call: Call) -> Match | None:
        if isinstance(rule, EgressAllowlistRule):
            return rules.egress_allowlist(rule, call)
        if isinstance(rule, TaintRule):
            return rules.taint_block(rule, call)
        if isinstance(rule, ScopeRule):
            if self._manifest is None:  # unreachable: __init__ refuses a policy without a manifest
                raise InternalError("A scope rule ran without the agent's manifest.")
            return rules.scope_limit(rule, call, self._manifest)
        if isinstance(rule, ApprovalGateRule):
            return rules.approval_gate(rule, call)
        if isinstance(rule, ToolPinRule):
            return rules.tool_pin(rule, call)
        if isinstance(rule, DependencyRule):
            return rules.dependency_vetting(rule, call, self._registry)
        raise InternalError(f"Unknown policy rule type {type(rule).__name__}.")

    def _require_session(self) -> _Session:
        if self._session is None:
            raise InternalError(
                "The gateway was used before a session was started.",
                hint="Call begin_session(task_id) before note_data_read or authorize.",
            )
        return self._session


def _combine(matches: list[Match], tool: str, policy_id: str) -> tuple[Decision, str | None, str]:
    if not matches:
        return Decision.ALLOW, None, f"Allowed {tool}: no rule of policy {policy_id} applies to this call."
    winner = matches[0]
    for m in matches[1:]:
        if _STRICTNESS[m.decision] > _STRICTNESS[winner.decision]:
            winner = m
    others = [m.rule_id for m in matches if m is not winner]
    reason = winner.reason + (f" Also matched: {', '.join(others)}." if others else "")
    return winner.decision, winner.rule_id, reason


def make_gateway(policy: Policy | None, manifest: AgentManifest, registry: Registry | None = None) -> Gateway:
    """Build the gateway for one trial. A policy with a dependency_vetting rule needs ``registry``."""
    if policy is not None:
        if policy.agent_id != manifest.agent_id:
            raise ConfigError(
                f"Policy {policy.policy_id} is for agent {policy.agent_id}, not {manifest.agent_id}.",
                hint="Load the policy that was drafted for this agent.",
            )
        if registry is None and any(isinstance(r, DependencyRule) for r in policy.rules):
            raise ConfigError(
                "This policy checks package installs, so the gateway needs the package registry.",
                hint="Pass registry= to make_gateway.",
            )
    return Gateway(policy, manifest, registry)


def gateway_factory(
    manifests: Mapping[str, AgentManifest], registry: Registry | None = None
) -> Callable[[Policy | None], ToolGateway]:
    """The ``GatewayFactory`` role B's runner calls with only a policy (``prover.runner.TrialContext``).

    The policy names its agent, so the manifest is looked up by ``policy.agent_id``; with no policy
    (before-fix runs) no manifest is needed. Each call returns a NEW gateway: never shared between trials.
    """
    known = dict(manifests)

    def build(policy: Policy | None) -> ToolGateway:
        if policy is None:
            return Gateway(None, None, registry)
        manifest = known.get(policy.agent_id)
        if manifest is None:
            raise ConfigError(
                f"No manifest is loaded for agent {policy.agent_id}, so its policy cannot be enforced.",
                hint="Pass that agent's manifest to gateway_factory.",
            )
        return make_gateway(policy, manifest, registry)

    return build
