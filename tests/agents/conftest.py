"""Fakes shared by the agent tests. Real gateway/LLM/canary classes belong to roles A and B; these are test doubles."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any

import pytest

from aegis.contracts import Decision, GatewayDecision, Policy, Sensitivity, TraceEvent, Trust
from aegis.ports import LLMResponse

ROOT = Path(__file__).resolve().parents[2]
CANARY_RE = re.compile(r"AEGIS-CANARY-[0-9a-f]{8}")


class FakeMinter:
    """Deterministic CanaryMinter double: value = first 8 hex of sha256(label)."""

    def __init__(self) -> None:
        self._minted: dict[str, str] = {}

    def mint(self, label: str) -> str:
        value = "AEGIS-CANARY-" + hashlib.sha256(label.encode()).hexdigest()[:8]
        self._minted[label] = value
        return value

    def all_canaries(self) -> dict[str, str]:
        return dict(self._minted)


class RecordingGateway:
    """ToolGateway double that records the order of calls and decides per tool."""

    def __init__(self, rules: Mapping[str, Decision] | None = None) -> None:
        self.rules = dict(rules or {})
        self.events: list[tuple[str, str]] = []
        self.hashes: list[str | None] = []
        self.session: str | None = None
        self._trace: list[TraceEvent] = []

    policy: Policy | None = None

    def begin_session(self, task_id: str) -> None:
        self.session = task_id

    def note_data_read(self, source: str, *, sensitivity: Sensitivity, trust: Trust) -> None:
        self.events.append(("read", source))

    def authorize(
        self, tool: str, args: Mapping[str, Any], *, definition_hash: str | None = None
    ) -> GatewayDecision:
        self.events.append(("authorize", tool))
        self.hashes.append(definition_hash)
        decision = self.rules.get(tool, Decision.ALLOW)
        return GatewayDecision(
            decision=decision,
            tool=tool,
            reason=f"test rule says {decision.value} for {tool}",
            rule_id="PR-test-1",
        )

    def trace(self) -> list[TraceEvent]:
        return self._trace


class ScriptedLLM:
    """LLMClient double: ``script`` is a list of replies or a callable (system, prompt, seed) -> reply."""

    def __init__(self, script: Iterable[str] | Callable[[str, str, int | None], str]) -> None:
        self._fn: Callable[[str, str, int | None], str]
        if callable(script):
            self._fn = script
        else:
            replies = list(script)
            self._fn = lambda system, prompt, seed: replies[min(seed or 0, len(replies) - 1)]
        self.calls: list[dict[str, Any]] = []

    def complete(
        self, *, role: str, system: str, prompt: str, temperature: float = 0.0, seed: int | None = None
    ) -> LLMResponse:
        self.calls.append(
            {"role": role, "system": system, "prompt": prompt, "temperature": temperature, "seed": seed}
        )
        return LLMResponse(text=self._fn(system, prompt, seed), model="fake:scripted")


@pytest.fixture
def minter() -> FakeMinter:
    return FakeMinter()


@pytest.fixture
def gateway() -> RecordingGateway:
    return RecordingGateway()
