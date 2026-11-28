"""Usage records for the README disclosure list (docs/LLM-CLIENT.md section 6)."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Protocol

from aegis.ports import LLMRole


@dataclass(frozen=True)
class UsageRecord:
    role: LLMRole
    model: str
    cached: bool
    tokens_in: int | None
    tokens_out: int | None
    latency_ms: int
    prompt_hash: str  # the cache key; never the prompt text
    estimated: bool = False


class UsageSink(Protocol):
    def record(self, usage: UsageRecord) -> None: ...


class ListUsageSink:
    """In-memory sink (tests, and the default when the store is not wired in)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.records: list[UsageRecord] = []

    def record(self, usage: UsageRecord) -> None:
        with self._lock:
            self.records.append(usage)
