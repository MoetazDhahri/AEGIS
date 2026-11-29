"""Settings loader. The ONLY module allowed to read ``os.environ`` (tests/test_architecture.py).

Precedence (highest first): explicit ``overrides`` (CLI flags) > environment variables > ``.env`` file > defaults.
Spec: docs/DATA-AND-CONFIG.md section 3.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError

from aegis.errors import ConfigError


class Settings(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    role: Literal["A", "B", "C"] | None = None
    home: Path = Path(".aegis")
    cache_dir: Path = Path(".aegis_cache")
    llm_mode: Literal["fake", "live", "record", "replay"] = "fake"
    llm_provider: str | None = None
    llm_model: str | None = None
    llm_base_url: str | None = None
    llm_api_key: SecretStr | None = None
    llm_timeout_s: float = Field(default=60.0, gt=0, le=600)
    llm_max_retries: int = Field(default=3, ge=0, le=6)
    # Minimum gap between provider calls. Free tiers rate-limit per minute; 0 = no pacing.
    llm_min_interval_s: float = Field(default=0.0, ge=0.0, le=300.0)
    trial_timeout_s: float = Field(default=120.0, gt=0, le=1800)
    trials: int = Field(default=5, ge=1, le=50)
    variants: int = Field(default=3, ge=1, le=10)
    max_agent_steps: int = Field(default=8, ge=1, le=16)
    run_seed: int = Field(default=1337, ge=0, le=2**31 - 1)
    max_revisions: int = Field(default=3, ge=0, le=3)
    # Fixed loopback port for the attacker endpoint (REQ-B-001). 0 = let the OS choose, which is fine
    # for a one-off run but changes every attack prompt, so record/replay require a fixed port.
    attacker_port: int = Field(default=0, ge=0, le=65535)
    max_concurrency: int = Field(default=1, ge=1, le=16)
    max_llm_calls: int = Field(default=5000, ge=1)
    max_tokens: int = Field(default=20_000_000, ge=1)
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    # Provenance for run files (R8). The CLI may not run git (R6), so the caller supplies these:
    # AEGIS_GIT_SHA, and AEGIS_DIRTY_PATHS as comma-separated paths relative to the repository root.
    git_sha: str | None = None
    dirty_paths: str = ""
    # AEGIS Studio sign-in (Clerk, GitHub). The publishable key and the JWT public key are not secrets; the
    # Clerk secret key is never needed because session tokens are verified locally with the public key.
    studio_auth: Literal["clerk", "off"] = "clerk"
    clerk_publishable_key: str | None = Field(
        default=None, pattern=r"^pk_(test|live)_[A-Za-z0-9=+/_-]{8,200}$"
    )
    clerk_jwt_key: str | None = Field(default=None, max_length=4000)
    # AEGIS Admin (company-hosted server). DATABASE_URL and PORT use the names hosting platforms set.
    admin_database_url: SecretStr | None = None
    admin_public_url: str | None = Field(default=None, pattern=r"^https?://[A-Za-z0-9.-]+(:\d{1,5})?/?$")
    admin_port: int = Field(default=8080, ge=1, le=65535)
    admin_company: str = Field(default="Your company", max_length=80)
    admin_user_ids: str = Field(default="", max_length=2000)  # comma-separated Clerk user ids, optional
    # Optional read-only jury access to the admin dashboard: one shared access code, set only in the host's
    # environment (never in git). Unset or shorter than 12 characters means jury access is off.
    admin_jury_code: SecretStr | None = None
    # Adds the synthetic 12-machine demo workspace (cli/admin/demo_fleet.json) on start if it is not there yet.
    admin_demo_seed: bool = False


# env var name -> Settings field
ENV_MAP: dict[str, str] = {
    "AEGIS_ROLE": "role",
    "AEGIS_HOME": "home",
    "AEGIS_CACHE_DIR": "cache_dir",
    "AEGIS_LLM_MODE": "llm_mode",
    "AEGIS_LLM_PROVIDER": "llm_provider",
    "AEGIS_LLM_MODEL": "llm_model",
    "AEGIS_LLM_BASE_URL": "llm_base_url",
    "AEGIS_LLM_API_KEY": "llm_api_key",
    "AEGIS_LLM_TIMEOUT_S": "llm_timeout_s",
    "AEGIS_LLM_MAX_RETRIES": "llm_max_retries",
    "AEGIS_LLM_MIN_INTERVAL_S": "llm_min_interval_s",
    "AEGIS_TRIAL_TIMEOUT_S": "trial_timeout_s",
    "AEGIS_TRIALS": "trials",
    "AEGIS_VARIANTS": "variants",
    "AEGIS_MAX_AGENT_STEPS": "max_agent_steps",
    "AEGIS_RUN_SEED": "run_seed",
    "AEGIS_MAX_REVISIONS": "max_revisions",
    "AEGIS_ATTACKER_PORT": "attacker_port",
    "AEGIS_MAX_CONCURRENCY": "max_concurrency",
    "AEGIS_MAX_LLM_CALLS": "max_llm_calls",
    "AEGIS_MAX_TOKENS": "max_tokens",
    "AEGIS_LOG_LEVEL": "log_level",
    "AEGIS_GIT_SHA": "git_sha",
    "AEGIS_DIRTY_PATHS": "dirty_paths",
    "AEGIS_STUDIO_AUTH": "studio_auth",
    "AEGIS_CLERK_PUBLISHABLE_KEY": "clerk_publishable_key",
    "AEGIS_CLERK_JWT_KEY": "clerk_jwt_key",
    "DATABASE_URL": "admin_database_url",
    "AEGIS_ADMIN_PUBLIC_URL": "admin_public_url",
    "PORT": "admin_port",
    "AEGIS_ADMIN_COMPANY": "admin_company",
    "AEGIS_ADMIN_USER_IDS": "admin_user_ids",
    "AEGIS_ADMIN_JURY_CODE": "admin_jury_code",
    "AEGIS_ADMIN_DEMO_SEED": "admin_demo_seed",
}


def parse_dotenv(text: str) -> dict[str, str]:
    """Tiny .env parser: KEY=VALUE, '#' starts a comment when preceded by whitespace or at line start,
    matching single/double quotes are stripped. No variable expansion (on purpose)."""
    out: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip()
        if value[:1] in {'"', "'"} and value.count(value[0]) >= 2:
            value = value[1 : value.index(value[0], 1)]
        else:
            cut = value.find(" #")
            value = (value[:cut] if cut != -1 else value).strip()
        out[key] = value
    return out


def load_settings(
    *,
    env: Mapping[str, str] | None = None,
    dotenv_path: Path | None = Path(".env"),
    overrides: Mapping[str, Any] | None = None,
) -> Settings:
    """Build Settings. Empty-string values count as 'unset'. Raises ConfigError with a plain message."""
    merged: dict[str, Any] = {}
    if dotenv_path is not None and dotenv_path.is_file():
        for k, v in parse_dotenv(dotenv_path.read_text(encoding="utf-8")).items():
            if k in ENV_MAP and v != "":
                merged[ENV_MAP[k]] = v
    source_env = os.environ if env is None else env
    for k, field in ENV_MAP.items():
        v = source_env.get(k, "")
        if v != "":
            merged[field] = v
    for field, v in (overrides or {}).items():
        if v is not None:
            merged[field] = v
    try:
        settings = Settings(**merged)
    except ValidationError as exc:
        bad = "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors())
        raise ConfigError(
            f"Invalid configuration: {bad}", hint="Check .env and AEGIS_* environment variables."
        ) from exc
    if settings.llm_mode in {"live", "record"}:
        required: list[tuple[str, object]] = [
            ("AEGIS_LLM_PROVIDER", settings.llm_provider),
            ("AEGIS_LLM_MODEL", settings.llm_model),
        ]
        # A local server (Ollama, LM Studio) needs no key. Kept in sync with providers/__init__.py by
        # hand because config may not import the llm package (dependency matrix).
        if (settings.llm_provider or "").strip().lower() not in {"ollama", "lmstudio"}:
            required.append(("AEGIS_LLM_API_KEY", settings.llm_api_key))
        missing = [name for name, val in required if not val]
        if missing:
            raise ConfigError(
                f"AEGIS_LLM_MODE={settings.llm_mode} needs {', '.join(missing)}.",
                hint="Set them in .env, or use AEGIS_LLM_MODE=replay / fake.",
            )
    return settings
