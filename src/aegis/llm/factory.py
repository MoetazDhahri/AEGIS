"""make_client: the single entry point other packages use to get an LLMClient."""

from __future__ import annotations

from aegis.config import Settings
from aegis.errors import ConfigError
from aegis.llm.cache import ResponseCache
from aegis.llm.client import CachingClient
from aegis.llm.fake import FakeLLM
from aegis.llm.providers import build_provider
from aegis.llm.providers.base import Provider
from aegis.llm.usage import UsageSink
from aegis.ports import LLMClient


def make_client(
    settings: Settings,
    *,
    sink: UsageSink | None = None,
    provider: Provider | None = None,
    git_sha: str = "unknown",
) -> LLMClient:
    """Build the client for ``settings.llm_mode``. ``provider`` lets tests inject a stub vendor."""
    mode = settings.llm_mode
    if mode == "fake":
        return FakeLLM()
    if not settings.llm_provider or not settings.llm_model:
        raise ConfigError(
            f"AEGIS_LLM_MODE={mode} needs AEGIS_LLM_PROVIDER and AEGIS_LLM_MODEL.",
            hint="They select the cache folder and cache keys, even in replay mode.",
        )
    model_id = f"{settings.llm_provider}:{settings.llm_model}"
    cache = ResponseCache(settings.cache_dir, model_id) if mode in {"record", "replay"} else None
    if mode == "replay":
        vendor = None  # replay must never build (or import) a provider
    else:
        vendor = provider if provider is not None else build_provider(settings)
    return CachingClient(
        mode=mode,
        model_id=model_id,
        provider=vendor,
        cache=cache,
        sink=sink,
        max_calls=settings.max_llm_calls,
        max_tokens=settings.max_tokens,
        max_retries=settings.llm_max_retries,
        min_interval_s=settings.llm_min_interval_s,
        timeout_s=settings.llm_timeout_s,
        git_sha=git_sha,
    )
