"""FakeLLM: deterministic scripted client for tests and for roles A/C before real keys exist.

Never touches the network or the disk. A call with no matching script entry raises
LLMReplayMissError, so tests fail loudly instead of passing on an accidental default.
Lookup order: exact call key -> "role:<role>" entry -> constructor default -> error.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from aegis.errors import LLMReplayMissError
from aegis.llm.keys import prompt_key
from aegis.ports import LLMResponse, LLMRole

FAKE_MODEL = "fake:fake-1"

Scripted = str | Callable[[str, str], str]


@dataclass(frozen=True)
class FakeCall:
    """One recorded call, for assertions in tests."""

    role: str
    system: str
    prompt: str
    temperature: float
    seed: int | None
    key: str


class FakeLLM:
    def __init__(
        self,
        script: Mapping[str, Scripted] | None = None,
        default: str | None = None,
    ) -> None:
        self._script: dict[str, Scripted] = dict(script or {})
        self._default = default
        self._lock = threading.Lock()
        self.calls: list[FakeCall] = []

    @staticmethod
    def key_for(
        role: str, system: str, prompt: str, temperature: float = 0.0, seed: int | None = None
    ) -> str:
        """Key to use in ``script`` for an exact call."""
        return prompt_key(
            role=role,
            model=FAKE_MODEL,
            system=system,
            prompt=prompt,
            temperature=temperature,
            seed=seed,
        )

    def complete(
        self,
        *,
        role: LLMRole,
        system: str,
        prompt: str,
        temperature: float = 0.0,
        seed: int | None = None,
    ) -> LLMResponse:
        key = self.key_for(role, system, prompt, temperature, seed)
        with self._lock:
            self.calls.append(FakeCall(role, system, prompt, temperature, seed, key))
        entry: Scripted | None = self._script.get(key)
        if entry is None:
            entry = self._script.get(f"role:{role}")
        if entry is None:
            entry = self._default
        if entry is None:
            raise LLMReplayMissError(
                f"FakeLLM has no scripted response for role={role!r} (key {key[:12]}).",
                hint="Add script[FakeLLM.key_for(...)] or script['role:<role>'] in the test.",
            )
        text = entry(system, prompt) if callable(entry) else entry
        return LLMResponse(text=text, model=FAKE_MODEL, cached=False)
