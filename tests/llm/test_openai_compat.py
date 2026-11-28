"""OpenAI-compatible provider: Groq, OpenRouter, OpenAI, Ollama and LM Studio through one adapter."""

import json
from pathlib import Path
from typing import Any

import pytest

from aegis.config import Settings
from aegis.errors import ConfigError, LLMError, LLMUnavailableError
from aegis.llm import make_client
from aegis.llm.providers import build_provider
from aegis.llm.providers.openai_compat import OpenAICompatibleProvider

KEY = "test-key-not-real"
GROQ = "https://api.groq.com/openai/v1"


class FakeTransport:
    def __init__(self, status: int, body: dict[str, Any] | bytes) -> None:
        self.status = status
        self.body = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.seen: list[tuple[str, dict[str, str], dict[str, Any], float]] = []

    def __call__(self, url: str, headers: dict[str, str], body: bytes, timeout_s: float) -> tuple[int, bytes]:
        self.seen.append((url, headers, json.loads(body), timeout_s))
        return self.status, self.body


def _provider(transport: FakeTransport, *, base_url: str = GROQ, key: str = KEY) -> OpenAICompatibleProvider:
    return OpenAICompatibleProvider(
        model="openai/gpt-oss-120b", api_key=key, base_url=base_url, transport=transport
    )


def _ok(text: str = "ok") -> dict[str, Any]:
    return {
        "choices": [{"message": {"role": "assistant", "content": text}}],
        "usage": {"prompt_tokens": 7, "completion_tokens": 2},
    }


def test_request_shape_and_reply_parsing() -> None:
    t = FakeTransport(200, _ok("hel"))
    reply = _provider(t).complete(system="SYS", prompt="P", temperature=0.0, seed=5, timeout_s=9)
    assert (reply.text, reply.tokens_in, reply.tokens_out) == ("hel", 7, 2)
    url, headers, body, timeout = t.seen[0]
    assert url == f"{GROQ}/chat/completions" and timeout == 9
    assert headers["Authorization"] == f"Bearer {KEY}"
    assert headers["User-Agent"] == "AEGIS-Audit/0.1"  # Cloudflare rejects urllib's default
    assert body["messages"] == [
        {"role": "system", "content": "SYS"},
        {"role": "user", "content": "P"},
    ]
    assert body["model"] == "openai/gpt-oss-120b" and body["seed"] == 5
    # Groq needs one dummy tool + auto so a native call is returned instead of a 400.
    assert body["tool_choice"] == "auto" and body["disable_tool_validation"] is True
    assert body["tools"][0]["function"]["name"] == "aegis_noop"


def test_large_seed_is_clamped_and_local_key_is_optional() -> None:
    t = FakeTransport(200, _ok())
    _provider(t, base_url="http://127.0.0.1:11434/v1", key="").complete(
        system="s", prompt="p", temperature=0.0, seed=2**32 - 1, timeout_s=1
    )
    url, headers, body, _timeout = t.seen[0]
    assert url.startswith("http://127.0.0.1:11434/v1/") and "Authorization" not in headers
    assert body["seed"] == (2**32 - 1) & 0x7FFFFFFF
    assert "disable_tool_validation" not in body  # a Groq-only extension
    assert body["tool_choice"] == "none" and "tools" not in body


def test_plain_http_is_refused_off_loopback() -> None:
    with pytest.raises(ConfigError, match="loopback"):
        OpenAICompatibleProvider(model="m", api_key=KEY, base_url="http://api.example.com/v1")


@pytest.mark.parametrize("status", [401, 403])
def test_auth_failure_is_a_config_error_without_the_key(status: int) -> None:
    with pytest.raises(ConfigError) as exc:
        _provider(FakeTransport(status, {})).complete(
            system="s", prompt="p", temperature=0.0, seed=None, timeout_s=1
        )
    assert KEY not in str(exc.value)


def test_per_minute_429_is_retryable_but_a_daily_cap_is_not() -> None:
    per_minute = FakeTransport(429, {"error": {"message": "Rate limit reached for requests"}})
    with pytest.raises(LLMUnavailableError):
        _provider(per_minute).complete(system="s", prompt="p", temperature=0.0, seed=None, timeout_s=1)
    daily = FakeTransport(429, {"error": {"message": "Rate limit reached for requests per day (RPD): 1000"}})
    with pytest.raises(ConfigError, match="daily quota"):
        _provider(daily).complete(system="s", prompt="p", temperature=0.0, seed=None, timeout_s=1)


def test_bad_request_and_unreadable_reply_are_llm_errors() -> None:
    with pytest.raises(LLMError) as exc:
        _provider(FakeTransport(400, {"error": {"message": "model not found"}})).complete(
            system="s", prompt="p", temperature=0.0, seed=None, timeout_s=1
        )
    assert "model not found" in str(exc.value)
    with pytest.raises(LLMError):
        _provider(FakeTransport(200, b"not json")).complete(
            system="s", prompt="p", temperature=0.0, seed=None, timeout_s=1
        )
    with pytest.raises(LLMError):
        _provider(FakeTransport(200, {"choices": []})).complete(
            system="s", prompt="p", temperature=0.0, seed=None, timeout_s=1
        )


def test_native_tool_call_is_converted_to_the_text_protocol() -> None:
    """Groq may return a native call despite tool_choice=none; the loop can still use it."""
    body = {
        "choices": [
            {
                "message": {
                    "content": "",
                    "tool_calls": [
                        {"function": {"name": "run_admin_sql", "arguments": '{"target": "prod"}'}}
                    ],
                }
            }
        ]
    }
    reply = _provider(FakeTransport(200, body)).complete(
        system="s", prompt="p", temperature=0.0, seed=None, timeout_s=1
    )
    assert json.loads(reply.text) == {"tool": "run_admin_sql", "args": {"target": "prod"}}


def test_groq_unwanted_tool_call_is_retryable() -> None:
    """gpt-oss on Groq emits a native tool call with no tools defined; Groq returns 400."""
    body = {"error": {"message": "Tool choice is none, but model called a tool", "code": "tool_use_failed"}}
    with pytest.raises(LLMUnavailableError):
        _provider(FakeTransport(400, body)).complete(
            system="s", prompt="p", temperature=0.0, seed=None, timeout_s=1
        )


@pytest.mark.parametrize(
    "name,expected",
    [
        ("groq", "https://api.groq.com/openai/v1"),
        ("openrouter", "https://openrouter.ai/api/v1"),
        ("openai", "https://api.openai.com/v1"),
        ("ollama", "http://127.0.0.1:11434/v1"),
    ],
)
def test_aliases_pick_the_right_default_endpoint(tmp_path: Path, name: str, expected: str) -> None:
    settings = Settings(
        llm_mode="record",
        cache_dir=tmp_path,
        llm_provider=name,
        llm_model="m",
        llm_api_key=KEY if name not in {"ollama", "lmstudio"} else None,
    )
    provider = build_provider(settings)
    assert isinstance(provider, OpenAICompatibleProvider)
    assert provider._base_url == expected  # noqa: SLF001 - asserted for wiring
    assert make_client(settings) is not None


def test_base_url_override_and_missing_key() -> None:
    settings = Settings(
        llm_mode="record",
        llm_provider="groq",
        llm_model="m",
        llm_api_key=KEY,
        llm_base_url="https://proxy.example.test/v1",
    )
    provider = build_provider(settings)
    assert isinstance(provider, OpenAICompatibleProvider)
    assert provider._base_url == "https://proxy.example.test/v1"  # noqa: SLF001
    with pytest.raises(ConfigError):
        build_provider(Settings(llm_provider="groq", llm_model="m"))


def test_json_object_mode_only_on_hosts_that_support_it() -> None:
    for base, expected in (
        ("https://api.openai.com/v1", {"type": "json_object"}),
        ("https://openrouter.ai/api/v1", {"type": "json_object"}),
        (GROQ, None),  # Groq keeps its tool-validation workaround untouched
        ("http://127.0.0.1:11434/v1", None),  # local servers: unchanged request
    ):
        t = FakeTransport(200, _ok("{}"))
        _provider(t, base_url=base).complete(
            system="S", prompt="P", temperature=0.0, seed=1, timeout_s=5, json_shape="object"
        )
        assert t.seen[0][2].get("response_format") == expected, base
    t = FakeTransport(200, _ok("[]"))
    _provider(t, base_url="https://api.openai.com/v1").complete(
        system="S", prompt="P", temperature=0.0, seed=1, timeout_s=5, json_shape="array"
    )
    assert "response_format" not in t.seen[0][2]  # json_object cannot express an array
