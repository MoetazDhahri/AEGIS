"""LLM layer (role B). The only package allowed to talk to a model provider (R11)."""

from aegis.llm.cache import ResponseCache
from aegis.llm.client import CachingClient
from aegis.llm.factory import make_client
from aegis.llm.fake import FAKE_MODEL, FakeCall, FakeLLM
from aegis.llm.keys import prompt_key
from aegis.llm.usage import ListUsageSink, UsageRecord, UsageSink

__all__ = [
    "FAKE_MODEL",
    "CachingClient",
    "FakeCall",
    "FakeLLM",
    "ListUsageSink",
    "ResponseCache",
    "UsageRecord",
    "UsageSink",
    "make_client",
    "prompt_key",
]
