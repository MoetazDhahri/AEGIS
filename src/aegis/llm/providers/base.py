"""Provider-neutral interface. A vendor module implements this and nothing else.

Vendor modules map their own errors: auth failure -> ConfigError (never retried);
timeouts, connection errors, HTTP 429/5xx -> LLMUnavailableError (retried by the client).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class ProviderReply:
    text: str
    tokens_in: int | None = None
    tokens_out: int | None = None


class Provider(Protocol):
    name: str
    model: str

    def complete(
        self, *, system: str, prompt: str, temperature: float, seed: int | None, timeout_s: float
    ) -> ProviderReply: ...
