"""AEGIS exception hierarchy and CLI exit codes. See docs/ERRORS-AND-LOGGING.md.

Rules:
- Raise the most specific subclass; never raise bare ``Exception``/``RuntimeError`` from AEGIS code.
- Never swallow: catch only to add context, to retry per the retry table, or at the CLI boundary.
- ``message`` is plain language for a non-expert; ``hint`` says what to do next.
- Never put secrets (API keys, canary values from real runs) in a message.
"""

from __future__ import annotations


class AegisError(Exception):
    """Base class. ``exit_code`` is what the CLI exits with when this reaches the top."""

    exit_code: int = 1

    def __init__(self, message: str, *, hint: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint

    def __str__(self) -> str:
        return f"{self.message} (hint: {self.hint})" if self.hint else self.message


class ConfigError(AegisError):
    """Missing/invalid configuration or environment."""

    exit_code = 2


class ContractError(AegisError):
    """Data crossing a module boundary failed validation (manifest, finding, policy, ...)."""

    exit_code = 3


class ManifestError(ContractError):
    """A manifest file is unreadable, too large, unsafe or invalid."""


class ScopeError(AegisError):
    """R4: the target is not registered as ours, or is not on loopback."""

    exit_code = 4


class ApprovalRequiredError(AegisError):
    """R7: an action needs a recorded human approval that does not exist."""

    exit_code = 5


class LLMError(AegisError):
    """Anything wrong with the language-model layer."""

    exit_code = 6


class LLMUnavailableError(LLMError):
    """Provider unreachable/timeouts after all retries."""


class LLMReplayMissError(LLMError):
    """Replay mode needed a response that is not in the cache. Never falls back to the network."""


class LLMCacheCorruptError(LLMError):
    """A cache file failed its integrity check."""


class LLMOutputInvalidError(LLMError):
    """Model output could not be parsed/validated after the allowed retries."""


class LLMBudgetExceededError(LLMError):
    """The call or token budget for this run was exhausted."""

    exit_code = 7


class StoreError(AegisError):
    """SQLite store failure (including attempted forbidden writes such as downgrading a finding)."""

    exit_code = 8


class EvaluationIntegrityError(AegisError):
    """R8: split hash mismatch, ground-truth misuse, or any other evaluation-integrity violation."""

    exit_code = 9


class TrialError(AegisError):
    """One trial failed for a technical reason (timeout, agent crash). Retried once, then excluded and counted."""

    exit_code = 10


class NotAvailableError(AegisError):
    """A command is specified but needs work from another role that has not landed yet (see docs/DECISIONS.md REQs)."""

    exit_code = 11


class InternalError(AegisError):
    """A bug. Always include enough context to reproduce."""

    exit_code = 70


EXIT_CODES: dict[str, int] = {
    "ok": 0,
    "unexpected": 1,
    "usage_or_config": 2,
    "contract": 3,
    "scope": 4,
    "approval_required": 5,
    "llm": 6,
    "budget": 7,
    "store": 8,
    "integrity": 9,
    "trial": 10,
    "not_available": 11,
    "internal": 70,
}
