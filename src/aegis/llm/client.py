"""LLMClient with live / record / replay modes, budgets, retries and usage logging.

Replay never touches the network: this module imports no HTTP library, and a cache miss raises
LLMReplayMissError instead of falling back to a provider or a fake (docs/LLM-CLIENT.md section 4).
"""

from __future__ import annotations

import logging
import random
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Literal

from aegis.errors import (
    ConfigError,
    LLMBudgetExceededError,
    LLMReplayMissError,
    LLMUnavailableError,
)
from aegis.llm.cache import ResponseCache
from aegis.llm.keys import prompt_key
from aegis.llm.providers.base import Provider, ProviderReply
from aegis.llm.usage import UsageRecord, UsageSink
from aegis.ports import LLMResponse, LLMRole

log = logging.getLogger("aegis.llm")

# The JSON shape each caller parses: fixgen and Studio drafts read one object, attackgen reads an array of
# strings. Explanations and demo-agent turns are plain text and are never sent in JSON mode.
JSON_SHAPES: dict[str, str] = {"fix": "object", "ingest": "object", "attack": "array"}

Mode = Literal["live", "record", "replay"]


def _jitter() -> float:
    # Jitter only spaces out retries; it never affects results (ERRORS-AND-LOGGING 1.3).
    return random.uniform(0.0, 0.25)  # noqa: S311


class CachingClient:
    def __init__(
        self,
        *,
        mode: Mode,
        model_id: str,
        provider: Provider | None,
        cache: ResponseCache | None,
        sink: UsageSink | None = None,
        max_calls: int = 5000,
        max_tokens: int = 20_000_000,
        max_retries: int = 3,
        min_interval_s: float = 0.0,
        timeout_s: float = 60.0,
        git_sha: str = "unknown",
        sleep: Callable[[float], None] = time.sleep,
        jitter: Callable[[], float] = _jitter,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if mode in {"live", "record"} and provider is None:
            raise ConfigError(f"Mode {mode!r} needs a provider.")
        if mode in {"record", "replay"} and cache is None:
            raise ConfigError(f"Mode {mode!r} needs a cache.")
        self._mode = mode
        self._model_id = model_id
        self._provider = provider
        self._cache = cache
        self._sink = sink
        self._max_calls = max_calls
        self._max_tokens = max_tokens
        self._max_retries = max_retries
        self._min_interval_s = min_interval_s
        self._timeout_s = timeout_s
        self._git_sha = git_sha
        self._sleep = sleep
        self._jitter = jitter
        self._clock = clock
        self._next_call_at = 0.0
        self._lock = threading.Lock()
        self.calls = 0
        self.tokens = 0

    def complete(
        self,
        *,
        role: LLMRole,
        system: str,
        prompt: str,
        temperature: float = 0.0,
        seed: int | None = None,
    ) -> LLMResponse:
        key = prompt_key(
            role=role,
            model=self._model_id,
            system=system,
            prompt=prompt,
            temperature=temperature,
            seed=seed,
        )
        self._reserve_call()
        started = time.monotonic()

        if self._mode == "replay":
            assert self._cache is not None
            entry = self._cache.read(key)
            if entry is None:
                log.warning(
                    "No recorded response for this call.",
                    extra={"event": "llm_replay_miss", "role": role, "prompt_hash": key},
                )
                raise LLMReplayMissError(
                    "No recorded response for this call.",
                    hint="Re-record with AEGIS_LLM_MODE=record and disclose it.",
                )
            self._emit(role, True, entry.tokens_in, entry.tokens_out, started, key)
            return LLMResponse(text=entry.text, model=self._model_id, cached=True)

        self._throttle()
        started = time.monotonic()
        reply = self._call_provider(system, prompt, temperature, seed, role)
        latency_ms = int((time.monotonic() - started) * 1000)
        if self._mode == "record":
            assert self._cache is not None
            self._cache.write(
                key,
                role=role,
                model=self._model_id,
                temperature=temperature,
                seed=seed,
                text=reply.text,
                tokens_in=reply.tokens_in,
                tokens_out=reply.tokens_out,
                latency_ms=latency_ms,
                git_sha=self._git_sha,
                recorded_at=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            )
        self._emit(role, False, reply.tokens_in, reply.tokens_out, started, key, reply.text)
        return LLMResponse(text=reply.text, model=self._model_id, cached=False)

    # -- internals ------------------------------------------------------------------------
    def _throttle(self) -> None:
        """Space provider calls out; free tiers rate-limit per minute. Cache hits never wait."""
        if self._min_interval_s <= 0:
            return
        with self._lock:
            now = self._clock()
            wait = self._next_call_at - now
            self._next_call_at = max(now, self._next_call_at) + self._min_interval_s
        if wait > 0:
            self._sleep(wait)

    def _reserve_call(self) -> None:
        """Fail BEFORE the call that would exceed a budget."""
        with self._lock:
            if self.calls + 1 > self._max_calls or self.tokens >= self._max_tokens:
                raise LLMBudgetExceededError(
                    "The language-model budget for this run is used up.",
                    hint="Raise AEGIS_MAX_LLM_CALLS / AEGIS_MAX_TOKENS or use a replay cache.",
                )
            self.calls += 1

    def _json_shape(self, role: str, system: str, prompt: str) -> str | None:
        """The JSON shape a role's caller parses, when the provider can enforce it; otherwise None.

        Only providers that declare ``supports_json_mode`` are asked (others get the exact same request as
        before). The prompt must itself ask for JSON, because some APIs refuse JSON mode otherwise.
        """
        if not getattr(self._provider, "supports_json_mode", False):
            return None
        shape = JSON_SHAPES.get(role)
        if shape is None or "json" not in f"{system}\n{prompt}".lower():
            return None
        return shape

    def _call_provider(
        self, system: str, prompt: str, temperature: float, seed: int | None, role: str = ""
    ) -> ProviderReply:
        assert self._provider is not None
        delay = 1.0
        last = "unknown cause"
        shape = self._json_shape(role, system, prompt)
        extra: dict[str, Any] = {"json_shape": shape} if shape else {}
        for attempt in range(self._max_retries + 1):
            try:
                return self._provider.complete(
                    system=system,
                    prompt=prompt,
                    temperature=temperature,
                    seed=seed,
                    timeout_s=self._timeout_s,
                    **extra,
                )
            except LLMUnavailableError as exc:
                last = exc.message
                if attempt == self._max_retries:
                    raise LLMUnavailableError(
                        f"The language-model provider could not be reached after retries ({last}).",
                        hint="Check the network and AEGIS_LLM_* settings, or use replay mode.",
                    ) from exc
                log.warning(
                    "Provider call failed, retrying.",
                    extra={"event": "llm_retry", "attempt": attempt + 1, "reason": last},
                )
                self._sleep(delay + self._jitter())
                delay *= 2
        raise AssertionError("unreachable")  # pragma: no cover

    def _emit(
        self,
        role: LLMRole,
        cached: bool,
        tokens_in: int | None,
        tokens_out: int | None,
        started: float,
        key: str,
        text: str = "",
    ) -> None:
        estimated = False
        if not cached:
            # Cached responses cost nothing, so they never count against the token budget.
            if tokens_in is None and tokens_out is None:
                tokens_out, estimated = max(1, len(text) // 4), True
            with self._lock:
                self.tokens += (tokens_in or 0) + (tokens_out or 0)
        latency_ms = int((time.monotonic() - started) * 1000)
        log.info(
            "LLM call finished.",
            extra={"event": "llm_call", "role": role, "cached": cached, "prompt_hash": key},
        )
        if self._sink is not None:
            self._sink.record(
                UsageRecord(
                    role=role,
                    model=self._model_id,
                    cached=cached,
                    tokens_in=tokens_in,
                    tokens_out=tokens_out,
                    latency_ms=latency_ms,
                    prompt_hash=key,
                    estimated=estimated,
                )
            )
