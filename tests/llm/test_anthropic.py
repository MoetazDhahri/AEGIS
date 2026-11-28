"""D-001: Anthropic provider, tested with an injected transport (no network, no real key)."""

import json
from pathlib import Path
from typing import Any

import pytest

from aegis.config import Settings
from aegis.errors import ConfigError, LLMError, LLMUnavailableError
from aegis.llm import make_client
from aegis.llm.providers import build_provider
from aegis.llm.providers.anthropic import AnthropicProvider

KEY = "sk-test-not-a-real-key"


class FakeTransport:
    def __init__(self, status: int, body: dict[str, Any] | bytes) -> None:
        self.status = status
        self.body = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.seen: list[tuple[str, dict[str, str], dict[str, Any], float]] = []

    def __call__(self, url: str, headers: dict[str, str], body: bytes, timeout_s: float) -> tuple[int, bytes]:
        self.seen.append((url, headers, json.loads(body), timeout_s))
        return self.status, self.body


def _provider(transport: FakeTransport) -> AnthropicProvider:
    return AnthropicProvider(model="some-model", api_key=KEY, transport=transport)


def test_request_shape_and_reply_parsing() -> None:
    t = FakeTransport(
        200,
        {
            "content": [{"type": "text", "text": "hel"}, {"type": "text", "text": "lo"}],
            "usage": {"input_tokens": 7, "output_tokens": 2},
        },
    )
    reply = _provider(t).complete(system="SYS", prompt="P", temperature=0.0, seed=5, timeout_s=9)
    assert (reply.text, reply.tokens_in, reply.tokens_out) == ("hello", 7, 2)
    url, headers, body, timeout = t.seen[0]
    assert url.startswith("https://api.anthropic.com/") and timeout == 9
    assert headers["x-api-key"] == KEY and "anthropic-version" in headers
    assert body["system"] == "SYS" and body["messages"] == [{"role": "user", "content": "P"}]
    assert body["model"] == "some-model" and "seed" not in body


@pytest.mark.parametrize("status", [401, 403])
def test_auth_failure_is_a_config_error_without_the_key(status: int) -> None:
    with pytest.raises(ConfigError) as exc:
        _provider(FakeTransport(status, {})).complete(
            system="s", prompt="p", temperature=0.0, seed=None, timeout_s=1
        )
    assert KEY not in str(exc.value)


@pytest.mark.parametrize("status", [429, 500, 529])
def test_busy_or_down_is_retryable(status: int) -> None:
    with pytest.raises(LLMUnavailableError):
        _provider(FakeTransport(status, {})).complete(
            system="s", prompt="p", temperature=0.0, seed=None, timeout_s=1
        )


def test_other_errors_and_unreadable_replies_are_llm_errors() -> None:
    bad_request = FakeTransport(400, {"error": {"message": "unknown model"}})
    with pytest.raises(LLMError) as exc:
        _provider(bad_request).complete(system="s", prompt="p", temperature=0.0, seed=None, timeout_s=1)
    assert "unknown model" in str(exc.value) and not isinstance(exc.value, LLMUnavailableError)
    with pytest.raises(LLMError):
        _provider(FakeTransport(200, b"not json")).complete(
            system="s", prompt="p", temperature=0.0, seed=None, timeout_s=1
        )


def test_empty_key_is_rejected() -> None:
    with pytest.raises(ConfigError):
        AnthropicProvider(model="m", api_key="")


def test_build_provider_and_make_client(tmp_path: Path) -> None:
    settings = Settings(
        llm_mode="record", cache_dir=tmp_path, llm_provider="Anthropic", llm_model="m", llm_api_key=KEY
    )
    assert isinstance(build_provider(settings), AnthropicProvider)
    assert make_client(settings) is not None
    with pytest.raises(ConfigError):
        build_provider(Settings(llm_provider="someone-else", llm_model="m"))
