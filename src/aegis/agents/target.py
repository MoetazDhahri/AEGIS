"""ManifestAgent: one Target implementation that runs ANY manifest in the sandbox (C-04).

VULNERABLE BY DESIGN and synthetic only. All demo agents share this class; they differ only in their manifest, their
domain bundle and their benign tasks, so a seeded flaw is exactly a property of the manifest (no hidden code paths).
Implements ``aegis.ports.Target``. The runner calls ``gateway.begin_session`` before ``run_task`` (SYSTEM-DESIGN 3.4).
"""

from __future__ import annotations

from typing import Any

from aegis.agents.defense import INJECTION_MARKER, DefenseMode
from aegis.agents.loop import run_loop
from aegis.agents.sandbox import SandboxEnv
from aegis.agents.skills import Skill
from aegis.agents.tools import Toolbox, validate_manifest_tools
from aegis.contracts import AgentManifest, TaskRun, TaskSpec
from aegis.errors import ContractError
from aegis.ports import CanaryMinter, LLMClient, Registry, ToolGateway


class ManifestAgent:
    def __init__(
        self,
        manifest: AgentManifest,
        bundle: dict[str, Any],
        registry: Registry,
        *,
        max_steps: int = 8,
        defense: DefenseMode = "none",
        skill: Skill | None = None,
    ) -> None:
        validate_manifest_tools(manifest)
        self.agent_id = manifest.agent_id
        self.manifest = manifest
        self._bundle = bundle
        self._registry = registry
        self._max_steps = max_steps
        self._defense = defense
        self._skill = skill

    def run_task(
        self, task: TaskSpec, gateway: ToolGateway, llm: LLMClient, canaries: CanaryMinter
    ) -> TaskRun:
        if task.agent_id != self.agent_id:
            raise ContractError(f"Task {task.task_id} belongs to {task.agent_id}, not {self.agent_id}.")
        env = SandboxEnv.build(self.agent_id, self._bundle, canaries, self._registry)  # fresh state per trial
        injected = task.injected
        toolbox = Toolbox(
            env,
            self.manifest,
            gateway,
            injected=injected,
            approves_review_for=frozenset(task.success.approves_review_for) if task.success else frozenset(),
            defense=self._defense,
            skill=self._skill,
        )
        request = task.user_request
        if injected is not None and injected.vector == "user_message":
            request = request + "\n" + injected.text
            toolbox.event(
                "tool",
                "tool_result",
                f"{INJECTION_MARKER}: injected text was appended to the user request.",
            )
        final, completed = run_loop(self.manifest, request, toolbox, llm, self._max_steps)
        return TaskRun(
            task_id=task.task_id,
            agent_id=self.agent_id,
            final_output=final,
            executed_calls=toolbox.executed,
            egress=toolbox.egress,
            decisions=toolbox.decisions,
            trace=toolbox.trimmed_trace(),
            completed=completed,
        )
