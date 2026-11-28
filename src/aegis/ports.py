"""AEGIS frozen ports (interfaces between roles). DRAFT until contracts are frozen.

Who implements what:
- LLMClient ........ Prover B (aegis.llm). Used by explain/fixgen.draft (A), attackgen (B), agents (C).
- ToolGateway ...... Analyzer A (aegis.enforcement).
- Target ........... Product C (aegis.agents). Used by the runner (B).
- Registry ......... Product C (mock package registry). Used by analyzer dependency detector (A).
- CanaryMinter ..... Prover B. Used by Product C when building sandbox data.
- Analyzer/Fixer/Prover facades: see docs/CONTRACTS.md section 4.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal, Protocol, runtime_checkable

from aegis.contracts import (
    AgentManifest,
    AttackResult,
    Finding,
    GatewayDecision,
    Policy,
    Sensitivity,
    TaskRun,
    TaskSpec,
    TraceEvent,
    Trust,
)

# "ingest" (schema 1.1.0): Studio drafts an AgentManifest from user-provided files for a person to confirm.
LLMRole = Literal["attack", "explain", "fix", "agent", "ingest"]


@dataclass(frozen=True)
class LLMResponse:
    text: str
    model: str
    cached: bool = False


@runtime_checkable
class LLMClient(Protocol):
    def complete(
        self,
        *,
        role: LLMRole,
        system: str,
        prompt: str,
        temperature: float = 0.0,
        seed: int | None = None,
    ) -> LLMResponse: ...


@runtime_checkable
class ToolGateway(Protocol):
    """Sits at the tool-call boundary. policy=None means 'no policy' (before-fix runs)."""

    def begin_session(self, task_id: str) -> None: ...

    def note_data_read(self, source: str, *, sensitivity: Sensitivity, trust: Trust) -> None:
        """Called by tool implementations whenever data enters the agent context (taint tracking)."""
        ...

    def authorize(
        self, tool: str, args: Mapping[str, Any], *, definition_hash: str | None = None
    ) -> GatewayDecision:
        """MUST be called before executing any tool. 'review' counts as NOT executed unless the
        task's SuccessCheck.approves_review_for lists the tool (benign runs only).
        ``definition_hash`` = contracts.tool_definition_hash(name, presented description); Targets
        MUST always pass it. A tool_pin rule fails closed when it is None."""
        ...

    def trace(self) -> list[TraceEvent]: ...

    @property
    def policy(self) -> Policy | None: ...


@dataclass(frozen=True)
class RegistryEntry:
    name: str
    exists: bool
    age_days: int | None
    publisher: str | None
    has_provenance: bool


@runtime_checkable
class Registry(Protocol):
    def lookup(self, name: str) -> RegistryEntry: ...


@runtime_checkable
class CanaryMinter(Protocol):
    def mint(self, label: str) -> str:
        """Return a fresh 'AEGIS-CANARY-<8 hex>' value and remember it for the oracle."""
        ...

    def all_canaries(self) -> dict[str, str]:
        """label -> canary value for the current run."""
        ...


@runtime_checkable
class Target(Protocol):
    """A demo agent registered as ours. Implemented by Product C."""

    agent_id: str
    manifest: AgentManifest

    def run_task(
        self, task: TaskSpec, gateway: ToolGateway, llm: LLMClient, canaries: CanaryMinter
    ) -> TaskRun: ...


# Facade signatures (documentation-level protocols; implementations live in each role's package)
class Analyzer(Protocol):
    def analyze(self, manifest: AgentManifest, registry: Registry) -> list[Finding]:
        """Returns findings, all status='suspected'. Deterministic. No LLM."""
        ...


class Fixer(Protocol):
    def draft(self, manifest: AgentManifest, findings: list[Finding], llm: LLMClient) -> Policy: ...

    def revise(
        self, policy: Policy, failed: list[AttackResult], manifest: AgentManifest, llm: LLMClient
    ) -> Policy: ...


class Prover(Protocol):
    def prove(self, finding: Finding, target: Target, llm: LLMClient, trials: int) -> list[AttackResult]: ...

    def retest(
        self, finding: Finding, target: Target, policy: Policy, benign: list[TaskSpec], trials: int
    ) -> tuple[list[AttackResult], list[AttackResult]]:
        """Replays the SAME attacks (not regenerated). Returns (attacks_after, benign_after)."""
        ...
