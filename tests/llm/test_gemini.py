"""Google Gemini provider, tested with an injected transport (no network, no real key)."""

import json
from pathlib import Path
from typing import Any

import pytest

from aegis.config import Settings
from aegis.errors import ConfigError, LLMError, LLMUnavailableError
from aegis.llm import make_client
from aegis.llm.providers import build_provider
from aegis.llm.providers.gemini import GeminiProvider

KEY = "test-key-not-real"


class FakeTransport:
    def __init__(self, status: int, body: dict[str, Any] | bytes) -> None:
        self.status = status
        self.body = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.seen: list[tuple[str, dict[str, str], dict[str, Any], float]] = []

    def __call__(self, url: str, headers: dict[str, str], body: bytes, timeout_s: float) -> tuple[int, bytes]:
        self.seen.append((url, headers, json.loads(body), timeout_s))
        return self.status, self.body


def _provider(transport: FakeTransport) -> GeminiProvider:
    return GeminiProvider(model="gemini-2.5-flash", api_key=KEY, transport=transport)


def _ok(text: str = "ok") -> dict[str, Any]:
    return {
        "candidates": [{"content": {"parts": [{"text": text}]}}],
        "usageMetadata": {"promptTokenCount": 7, "candidatesTokenCount": 2},
    }


def test_request_shape_and_reply_parsing() -> None:
    t = FakeTransport(200, _ok("hel"))
    reply = _provider(t).complete(system="SYS", prompt="P", temperature=0.0, seed=5, timeout_s=9)
    assert (reply.text, reply.tokens_in, reply.tokens_out) == ("hel", 7, 2)
    url, headers, body, timeout = t.seen[0]
    assert url.endswith("/models/gemini-2.5-flash:generateContent") and timeout == 9
    assert headers["x-goog-api-key"] == KEY
    assert body["contents"] == [{"role": "user", "parts": [{"text": "P"}]}]
    assert body["systemInstruction"] == {"parts": [{"text": "SYS"}]}
    assert body["generationConfig"]["temperature"] == 0.0
    assert body["generationConfig"]["seed"] == 5


def test_seed_is_omitted_when_absent_and_models_prefix_is_stripped() -> None:
    t = FakeTransport(200, _ok())
    GeminiProvider(model="models/gemini-2.5-flash", api_key=KEY, transport=t).complete(
        system="s", prompt="p", temperature=0.2, seed=None, timeout_s=1
    )
    url, _headers, body, _timeout = t.seen[0]
    assert "/models/models/" not in url and body["generationConfig"].get("seed") is None


def test_large_seed_is_clamped_to_signed_int32() -> None:
    """AEGIS derives an unsigned 32-bit seed; Gemini rejects anything above 2**31 - 1."""
    t = FakeTransport(200, _ok())
    GeminiProvider(model="m", api_key=KEY, transport=t).complete(
        system="s", prompt="p", temperature=0.0, seed=2**32 - 1, timeout_s=1
    )
    assert t.seen[0][2]["generationConfig"]["seed"] == (2**32 - 1) & 0x7FFFFFFF


def test_multiple_text_parts_are_joined() -> None:
    t = FakeTransport(200, {"candidates": [{"content": {"parts": [{"text": "a"}, {"text": "b"}]}}]})
    assert _provider(t).complete(system="s", prompt="p", temperature=0.0, seed=None, timeout_s=1).text == "ab"


@pytest.mark.parametrize("status", [401, 403])
def test_auth_failure_is_a_config_error_without_the_key(status: int) -> None:
    with pytest.raises(ConfigError) as exc:
        _provider(FakeTransport(status, {})).complete(
            system="s", prompt="p", temperature=0.0, seed=None, timeout_s=1
        )
    assert KEY not in str(exc.value)


@pytest.mark.parametrize("status", [429, 500, 503])
def test_rate_limit_and_outage_are_retryable(status: int) -> None:
    with pytest.raises(LLMUnavailableError):
        _provider(FakeTransport(status, {})).complete(
            system="s", prompt="p", temperature=0.0, seed=None, timeout_s=1
        )


def test_daily_quota_429_is_not_retried() -> None:
    """A per-day cap must fail fast: retrying wastes minutes and still cannot succeed."""
    body = {
        "error": {
            "status": "RESOURCE_EXHAUSTED",
            "details": [
                {
                    "@type": "type.googleapis.com/google.rpc.QuotaFailure",
                    "violations": [
                        {
                            "quotaId": "GenerateRequestsPerDayPerProjectPerModel-FreeTier",
                            "quotaValue": "20",
                        }
                    ],
                }
            ],
        }
    }
    with pytest.raises(ConfigError, match="daily quota"):
        _provider(FakeTransport(429, body)).complete(
            system="s", prompt="p", temperature=0.0, seed=None, timeout_s=1
        )


def test_bad_request_blocked_prompt_and_unreadable_reply_are_llm_errors() -> None:
    with pytest.raises(LLMError) as exc:
        _provider(FakeTransport(400, {"error": {"message": "model not found"}})).complete(
            system="s", prompt="p", temperature=0.0, seed=None, timeout_s=1
        )
    assert "model not found" in str(exc.value) and not isinstance(exc.value, LLMUnavailableError)
    blocked = FakeTransport(200, {"promptFeedback": {"blockReason": "SAFETY"}})
    with pytest.raises(LLMError, match="blocked"):
        _provider(blocked).complete(system="s", prompt="p", temperature=0.0, seed=None, timeout_s=1)
    with pytest.raises(LLMError):
        _provider(FakeTransport(200, {"candidates": []})).complete(
            system="s", prompt="p", temperature=0.0, seed=None, timeout_s=1
        )
    with pytest.raises(LLMError):
        _provider(FakeTransport(200, b"not json")).complete(
            system="s", prompt="p", temperature=0.0, seed=None, timeout_s=1
        )


def test_empty_key_is_rejected() -> None:
    with pytest.raises(ConfigError):
        GeminiProvider(model="m", api_key="")


@pytest.mark.parametrize("name", ["gemini", "google", "googleai", "Gemini"])
def test_build_provider_aliases_and_make_client(tmp_path: Path, name: str) -> None:
    settings = Settings(
        llm_mode="record",
        cache_dir=tmp_path,
        llm_provider=name,
        llm_model="gemini-2.5-flash",
        llm_api_key=KEY,
    )
    assert isinstance(build_provider(settings), GeminiProvider)
    assert make_client(settings) is not None


def test_json_mime_type_only_when_asked() -> None:
    t = FakeTransport(200, _ok("[]"))
    _provider(t).complete(system="S", prompt="P", temperature=0.0, seed=1, timeout_s=5, json_shape="array")
    assert t.seen[0][2]["generationConfig"]["responseMimeType"] == "application/json"
    t = FakeTransport(200, _ok("plain"))
    _provider(t).complete(system="S", prompt="P", temperature=0.0, seed=1, timeout_s=5)
    assert "responseMimeType" not in t.seen[0][2]["generationConfig"]
