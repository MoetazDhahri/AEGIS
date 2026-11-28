"""Vendor providers. Anthropic was the original choice (D-001); Zhipu AI / BigModel (D-039) and
Google Gemini (D-040) were added for the keys the human supplied. All satisfy ``Provider``."""

from __future__ import annotations

from aegis.config import Settings
from aegis.errors import ConfigError
from aegis.llm.providers.base import Provider, ProviderReply

__all__ = ["Provider", "ProviderReply", "build_provider"]

ZHIPU_ALIASES = frozenset({"zhipu", "zhipuai", "bigmodel", "glm"})
GEMINI_ALIASES = frozenset({"gemini", "google", "googleai"})


def build_provider(settings: Settings) -> Provider:
    """Create the vendor client for live/record mode. Vendor imports stay inside this function."""
    name = (settings.llm_provider or "").strip().lower()
    if name == "anthropic":
        from aegis.llm.providers.anthropic import AnthropicProvider

        if settings.llm_model is None or settings.llm_api_key is None:
            raise ConfigError("Anthropic needs AEGIS_LLM_MODEL and AEGIS_LLM_API_KEY.")
        return AnthropicProvider(model=settings.llm_model, api_key=settings.llm_api_key.get_secret_value())
    if name in ZHIPU_ALIASES:
        from aegis.llm.providers.zhipu import ZhipuProvider

        if settings.llm_model is None or settings.llm_api_key is None:
            raise ConfigError("Zhipu AI needs AEGIS_LLM_MODEL and AEGIS_LLM_API_KEY.")
        return ZhipuProvider(model=settings.llm_model, api_key=settings.llm_api_key.get_secret_value())
    if name in GEMINI_ALIASES:
        from aegis.llm.providers.gemini import GeminiProvider

        if settings.llm_model is None or settings.llm_api_key is None:
            raise ConfigError("Gemini needs AEGIS_LLM_MODEL and AEGIS_LLM_API_KEY.")
        return GeminiProvider(model=settings.llm_model, api_key=settings.llm_api_key.get_secret_value())
    raise ConfigError(
        f"LLM provider {settings.llm_provider!r} is not supported.",
        hint="Set AEGIS_LLM_PROVIDER=gemini, zhipu or anthropic, or use AEGIS_LLM_MODE=fake or replay.",
    )
