"""Enforcement gateway (role A). Facade: ``make_gateway(policy, manifest, registry=None) -> ToolGateway``.

A-00 STUB: with ``policy=None`` (every before-fix run) the gateway allows every call, records the plain
reason and keeps the session taint flags exactly as the full engine will (docs/SYSTEM-DESIGN.md
section 2.4), so the demo agents and the runner can be built against it today. Loading a real policy
is the job of A-11 and is refused loudly until then, so a retest can never silently run with no rules.

Pure and deterministic: no LLM, no I/O, no clock, no randomness (R2, R15).
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from aegis.contracts import AgentManifest, Decision, GatewayDecision, Policy, Sensitivity, TraceEvent, Trust
from aegis.errors import InternalError
from aegis.ports import Registry

NO_POLICY_REASON = "No policy is loaded (before-fix run)."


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

    def __init__(self, policy: Policy | None, manifest: AgentManifest) -> None:
        self._policy = policy
        self._manifest = manifest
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
        del args, definition_hash  # read by the policy rules once A-11 lands
        decision = GatewayDecision(
            decision=Decision.ALLOW, tool=tool, reason=NO_POLICY_REASON, rule_id=None, tainted=session.tainted
        )
        self._trace.append(
            TraceEvent(
                step=len(self._trace),
                actor="gateway",
                kind="gateway_decision",
                summary=f"Allowed {tool}. {NO_POLICY_REASON}",
                tool=tool,
                decision=decision.decision,
                rule_id=None,
                tainted=session.tainted,
            )
        )
        return decision

    def trace(self) -> list[TraceEvent]:
        return list(self._trace)

    def _require_session(self) -> _Session:
        if self._session is None:
            raise InternalError(
                "The gateway was used before a session was started.",
                hint="Call begin_session(task_id) before note_data_read or authorize.",
            )
        return self._session


def make_gateway(policy: Policy | None, manifest: AgentManifest, registry: Registry | None = None) -> Gateway:
    """Build the gateway for one trial. ``registry`` is needed only by dependency_vetting rules (A-11)."""
    del registry
    if policy is not None:
        raise InternalError(
            "Policy enforcement is not implemented yet; only before-fix runs (no policy) work.",
            hint="Wait for task A-11 (enforcement gateway) before running a retest.",
        )
    return Gateway(policy, manifest)
