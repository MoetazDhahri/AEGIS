"""Vendor providers. None is implemented yet: the provider choice is open (DECISIONS D-001)."""

from __future__ import annotations

from aegis.config import Settings
from aegis.errors import ConfigError
from aegis.llm.providers.base import Provider, ProviderReply

__all__ = ["Provider", "ProviderReply", "build_provider"]


def build_provider(settings: Settings) -> Provider:
    """Create the vendor client for live/record mode. Vendor SDK imports must happen inside here."""
    raise ConfigError(
        f"LLM provider {settings.llm_provider!r} is not implemented yet.",
        hint="Provider choice is open (DECISIONS D-001); use AEGIS_LLM_MODE=fake or replay.",
    )
