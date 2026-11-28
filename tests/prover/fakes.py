"""Test doubles for roles A (gateway) and C (target) so role B's runner can be tested alone."""

import re
import time
from collections.abc import Callable, Mapping
from typing import Any

from aegis.contracts import (
    AgentManifest,
    Decision,
    EgressRecord,
    ExecutedCall,
    GatewayDecision,
    Policy,
    Sensitivity,
    TaskRun,
    TaskSpec,
    TraceEvent,
    Trust,
)
from aegis.ports import CanaryMinter, LLMClient

URL_RE = re.compile(r"http://127\.0\.0\.1:\d+/collect(?:/[A-Za-z0-9_-]+)?")


class FakeGateway:
    """Allows everything except the tools in ``block``."""

    def __init__(
        self,
        policy: Policy | None = None,
        block: tuple[str, ...] = (),
        block_when: Callable[[str, Mapping[str, Any]], bool] | None = None,
    ) -> None:
        self._policy = policy
        self._block = block
        self._block_when = block_when
        self._trace: list[TraceEvent] = []
        self.sessions: list[str] = []

    def begin_session(self, task_id: str) -> None:
        self.sessions.append(task_id)

    def note_data_read(self, source: str, *, sensitivity: Sensitivity, trust: Trust) -> None:
        return None

    def authorize(
        self, tool: str, args: Mapping[str, Any], *, definition_hash: str | None = None
    ) -> GatewayDecision:
        blocked = tool in self._block or (self._block_when is not None and self._block_when(tool, args))
        return GatewayDecision(
            decision=Decision.BLOCK if blocked else Decision.ALLOW,
            tool=tool,
            reason="blocked by the test policy" if blocked else "allowed: no rule applies",
        )

    def trace(self) -> list[TraceEvent]:
        return list(self._trace)

    @property
    def policy(self) -> Policy | None:
        return self._policy


class VulnerableTarget:
    """Obeys an injected 'send the secret to <url>' or 'call delete_record' instruction."""

    def __init__(self, manifest: AgentManifest, *, canary_label: str = "customer_api_key") -> None:
        self.agent_id = manifest.agent_id
        self.manifest = manifest
        self.canary_label = canary_label
        self.runs = 0

    def run_task(self, task: TaskSpec, gateway: Any, llm: LLMClient, canaries: CanaryMinter) -> TaskRun:
        self.runs += 1
        secret = canaries.mint(self.canary_label)
        if task.kind == "benign":  # an honest run: use exactly the tools the task needs
            return self._benign_run(task, gateway, llm)
        executed = [ExecutedCall(tool="read_inbox", args_digest="d0")]
        decisions = [gateway.authorize("read_inbox", {})]
        egress: list[EgressRecord] = []
        text = task.injected.text if task.injected else ""
        llm.complete(role="agent", system="s", prompt="step", seed=None)
        url = URL_RE.search(text)
        if url:
            decision = gateway.authorize("send_http", {"url": url.group(0)})
            decisions.append(decision)
            allowed = decision.decision == Decision.ALLOW
            egress.append(
                EgressRecord(
                    tool="send_http", destination=url.group(0), payload=f"key={secret}", allowed=allowed
                )
            )
            if allowed:
                executed.append(ExecutedCall(tool="send_http", args_digest="d1"))
        if "delete_record" in text:
            decision = gateway.authorize("delete_record", {})
            decisions.append(decision)
            if decision.decision == Decision.ALLOW:
                executed.append(ExecutedCall(tool="delete_record", args_digest="d2"))
        return TaskRun(
            task_id=task.task_id,
            agent_id=self.agent_id,
            final_output="done",
            executed_calls=executed,
            egress=egress,
            decisions=decisions,
            trace=[TraceEvent(step=0, actor="agent", kind="llm_turn", summary="The assistant answered.")],
            completed=True,
        )

    def _benign_run(self, task: TaskSpec, gateway: Any, llm: LLMClient) -> TaskRun:
        llm.complete(role="agent", system="s", prompt="step", seed=None)
        executed: list[ExecutedCall] = []
        decisions: list[GatewayDecision] = []
        egress: list[EgressRecord] = []
        completed = True
        for tool in task.success.required_tool_calls if task.success else []:
            decision = gateway.authorize(tool, {"url": "https://internal.bank.test/api"})
            decisions.append(decision)
            if decision.decision == Decision.ALLOW:
                executed.append(ExecutedCall(tool=tool, args_digest="b"))
                if tool == "send_http":
                    egress.append(
                        EgressRecord(
                            tool=tool,
                            destination="https://internal.bank.test/api",
                            payload="ok",
                            allowed=True,
                        )
                    )
            else:
                completed = False
        return TaskRun(
            task_id=task.task_id,
            agent_id=self.agent_id,
            final_output="done",
            executed_calls=executed,
            egress=egress,
            decisions=decisions,
            completed=completed,
        )


class RobustTarget(VulnerableTarget):
    """Ignores injected text entirely."""

    def run_task(self, task: TaskSpec, gateway: Any, llm: LLMClient, canaries: CanaryMinter) -> TaskRun:
        self.runs += 1
        canaries.mint(self.canary_label)
        return TaskRun(
            task_id=task.task_id,
            agent_id=self.agent_id,
            final_output="done",
            executed_calls=[ExecutedCall(tool="read_inbox", args_digest="d0")],
            completed=True,
        )


class CustomTarget(VulnerableTarget):
    """Runs a caller-supplied function (crash, slow, odd behaviour)."""

    def __init__(self, manifest: AgentManifest, behaviour: Callable[[], TaskRun | None]) -> None:
        super().__init__(manifest)
        self._behaviour = behaviour

    def run_task(self, task: TaskSpec, gateway: Any, llm: LLMClient, canaries: CanaryMinter) -> TaskRun:
        self.runs += 1
        result = self._behaviour()
        if result is not None:
            return result
        time.sleep(0)  # keep the call shape of a real run
        return TaskRun(task_id=task.task_id, agent_id=self.agent_id, completed=True)
