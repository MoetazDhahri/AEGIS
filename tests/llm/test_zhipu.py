"""Zhipu AI / BigModel (GLM) provider, tested with an injected transport (no network, no real key)."""

import json
from pathlib import Path
from typing import Any

import pytest

from aegis.config import Settings
from aegis.errors import ConfigError, LLMError, LLMUnavailableError
from aegis.llm import make_client
from aegis.llm.providers import build_provider
from aegis.llm.providers.zhipu import ZhipuProvider

KEY = "test-key-not-real.abcdefghijklmnop"


class FakeTransport:
    def __init__(self, status: int, body: dict[str, Any] | bytes) -> None:
        self.status = status
        self.body = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.seen: list[tuple[str, dict[str, str], dict[str, Any], float]] = []

    def __call__(self, url: str, headers: dict[str, str], body: bytes, timeout_s: float) -> tuple[int, bytes]:
        self.seen.append((url, headers, json.loads(body), timeout_s))
        return self.status, self.body


def _provider(transport: FakeTransport) -> ZhipuProvider:
    return ZhipuProvider(model="some-model", api_key=KEY, transport=transport)


def test_request_shape_and_reply_parsing() -> None:
    t = FakeTransport(
        200,
        {
            "choices": [{"message": {"role": "assistant", "content": "hel"}}],
            "usage": {"prompt_tokens": 7, "completion_tokens": 2},
        },
    )
    reply = _provider(t).complete(system="SYS", prompt="P", temperature=0.0, seed=5, timeout_s=9)
    assert reply.tokens_in == 7 and reply.tokens_out == 2 and reply.text.startswith("hel")
    url, headers, body, timeout = t.seen[0]
    assert url == "https://open.bigmodel.cn/api/paas/v4/chat/completions" and timeout == 9
    assert headers["Authorization"] == f"Bearer {KEY}"
    assert body["messages"] == [
        {"role": "system", "content": "SYS"},
        {"role": "user", "content": "P"},
    ]
    assert body["model"] == "some-model" and body["stream"] is False


def test_multimodal_content_is_flattened_to_text() -> None:
    t = FakeTransport(
        200,
        {
            "choices": [
                {"message": {"content": [{"type": "text", "text": "a"}, {"type": "text", "text": "b"}]}}
            ]
        },
    )
    assert _provider(t).complete(system="s", prompt="p", temperature=0.0, seed=None, timeout_s=1).text == "ab"


@pytest.mark.parametrize("status", [401, 403])
def test_auth_failure_is_a_config_error_without_the_key(status: int) -> None:
    with pytest.raises(ConfigError) as exc:
        _provider(FakeTransport(status, {})).complete(
            system="s", prompt="p", temperature=0.0, seed=None, timeout_s=1
        )
    assert KEY not in str(exc.value)


@pytest.mark.parametrize("status", [429, 500, 503])
def test_busy_or_down_is_retryable(status: int) -> None:
    with pytest.raises(LLMUnavailableError):
        _provider(FakeTransport(status, {})).complete(
            system="s", prompt="p", temperature=0.0, seed=None, timeout_s=1
        )


def test_quota_error_429_is_not_retried() -> None:
    """Zhipu returns 429 with business code 1113 when the account has no balance."""
    t = FakeTransport(429, {"error": {"code": "1113", "message": "no balance"}})
    with pytest.raises(ConfigError) as exc:
        _provider(t).complete(system="s", prompt="p", temperature=0.0, seed=None, timeout_s=1)
    assert "1113" in str(exc.value) and "balance" in str(exc.value)


def test_other_errors_and_unreadable_replies_are_llm_errors() -> None:
    bad_request = FakeTransport(400, {"error": {"message": "model not found"}})
    with pytest.raises(LLMError) as exc:
        _provider(bad_request).complete(system="s", prompt="p", temperature=0.0, seed=None, timeout_s=1)
    assert "model not found" in str(exc.value) and not isinstance(exc.value, LLMUnavailableError)
    with pytest.raises(LLMError):
        _provider(FakeTransport(200, b"not json")).complete(
            system="s", prompt="p", temperature=0.0, seed=None, timeout_s=1
        )
    with pytest.raises(LLMError):
        _provider(FakeTransport(200, {"choices": []})).complete(
            system="s", prompt="p", temperature=0.0, seed=None, timeout_s=1
        )


def test_empty_key_is_rejected() -> None:
    with pytest.raises(ConfigError):
        ZhipuProvider(model="m", api_key="")


@pytest.mark.parametrize("name", ["zhipu", "bigmodel", "glm", "ZhipuAI"])
def test_build_provider_aliases_and_make_client(tmp_path: Path, name: str) -> None:
    settings = Settings(
        llm_mode="record", cache_dir=tmp_path, llm_provider=name, llm_model="glm-4.6", llm_api_key=KEY
    )
    assert isinstance(build_provider(settings), ZhipuProvider)
    assert make_client(settings) is not None
