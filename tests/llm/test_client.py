"""B-01: record/replay client, cache integrity, budgets, retries, replay never uses the network."""

import json
import socket
from pathlib import Path
from typing import Any

import pytest

from aegis.config import Settings
from aegis.errors import (
    ConfigError,
    LLMBudgetExceededError,
    LLMCacheCorruptError,
    LLMReplayMissError,
    LLMUnavailableError,
)
from aegis.llm import CachingClient, FakeLLM, ListUsageSink, ResponseCache, make_client
from aegis.llm.providers.base import ProviderReply
from aegis.ports import LLMClient

MODEL = "stub:model-1"


class StubProvider:
    name = "stub"
    model = "model-1"

    def __init__(self, replies: list[Any] | None = None) -> None:
        self.replies = list(replies or [])
        self.calls = 0

    def complete(
        self, *, system: str, prompt: str, temperature: float, seed: int | None, timeout_s: float
    ) -> ProviderReply:
        self.calls += 1
        item = self.replies.pop(0) if self.replies else ProviderReply(f"echo:{prompt}", 10, 5)
        if isinstance(item, Exception):
            raise item
        return item  # type: ignore[no-any-return]


def _client(mode: str, tmp_path: Path, provider: StubProvider | None = None, **kw: Any) -> CachingClient:
    return CachingClient(
        mode=mode,  # type: ignore[arg-type]
        model_id=MODEL,
        provider=provider,
        cache=ResponseCache(tmp_path, MODEL) if mode != "live" else None,
        sleep=lambda _s: None,
        jitter=lambda: 0.0,
        **kw,
    )


def test_record_then_replay_offline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    prov = StubProvider()
    first = _client("record", tmp_path, prov).complete(role="attack", system="s", prompt="hello", seed=3)
    assert first.text == "echo:hello" and not first.cached

    def no_network(*_a: object, **_k: object) -> None:
        raise AssertionError("replay touched the network")

    monkeypatch.setattr(socket, "socket", no_network)
    second = _client("replay", tmp_path).complete(role="attack", system="s", prompt="hello", seed=3)
    assert second.text == "echo:hello" and second.cached
    assert prov.calls == 1


def test_replay_miss_is_loud_and_never_calls_a_provider(tmp_path: Path) -> None:
    with pytest.raises(LLMReplayMissError) as exc:
        _client("replay", tmp_path).complete(role="fix", system="s", prompt="p")
    assert "record" in str(exc.value)


def test_different_seed_is_a_different_entry(tmp_path: Path) -> None:
    rec = _client("record", tmp_path, StubProvider())
    rec.complete(role="agent", system="s", prompt="p", seed=1)
    rec.complete(role="agent", system="s", prompt="p", seed=2)
    assert len(list(ResponseCache(tmp_path, MODEL).directory.glob("*.json"))) == 2
    with pytest.raises(LLMReplayMissError):
        _client("replay", tmp_path).complete(role="agent", system="s", prompt="p", seed=3)


def test_tampered_cache_file_is_detected(tmp_path: Path) -> None:
    _client("record", tmp_path, StubProvider()).complete(role="fix", system="s", prompt="p")
    path = next(ResponseCache(tmp_path, MODEL).directory.glob("*.json"))
    data = json.loads(path.read_text(encoding="utf-8"))
    data["response_text"] = "changed"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(LLMCacheCorruptError):
        _client("replay", tmp_path).complete(role="fix", system="s", prompt="p")


def test_cache_file_stores_no_prompt(tmp_path: Path) -> None:
    prov = StubProvider([ProviderReply("answer", 1, 1)])
    _client("record", tmp_path, prov).complete(role="fix", system="SYS-SECRET", prompt="PROMPT-TEXT")
    path = next(ResponseCache(tmp_path, MODEL).directory.glob("*.json"))
    raw = path.read_text(encoding="utf-8")
    assert "SYS-SECRET" not in raw and "PROMPT-TEXT" not in raw


def test_retries_then_succeeds_and_then_gives_up(tmp_path: Path) -> None:
    ok = StubProvider([LLMUnavailableError("x"), LLMUnavailableError("x")])
    resp = _client("live", tmp_path, ok, max_retries=3).complete(role="fix", system="s", prompt="p")
    assert resp.text == "echo:p" and ok.calls == 3
    bad = StubProvider([LLMUnavailableError("x")] * 5)
    with pytest.raises(LLMUnavailableError):
        _client("live", tmp_path, bad, max_retries=2).complete(role="fix", system="s", prompt="p")
    assert bad.calls == 3


def test_auth_error_is_not_retried(tmp_path: Path) -> None:
    prov = StubProvider([ConfigError("bad key")])
    with pytest.raises(ConfigError):
        _client("live", tmp_path, prov).complete(role="fix", system="s", prompt="p")
    assert prov.calls == 1


def test_call_budget_blocks_before_the_extra_call(tmp_path: Path) -> None:
    prov = StubProvider()
    client = _client("live", tmp_path, prov, max_calls=2)
    client.complete(role="fix", system="s", prompt="1")
    client.complete(role="fix", system="s", prompt="2")
    with pytest.raises(LLMBudgetExceededError):
        client.complete(role="fix", system="s", prompt="3")
    assert prov.calls == 2


def test_token_budget_and_cached_calls_cost_no_tokens(tmp_path: Path) -> None:
    rec = _client("record", tmp_path, StubProvider(), max_tokens=15)
    rec.complete(role="fix", system="s", prompt="p")  # 10 + 5 tokens
    with pytest.raises(LLMBudgetExceededError):
        rec.complete(role="fix", system="s", prompt="q")
    rep = _client("replay", tmp_path, max_tokens=1)
    rep.complete(role="fix", system="s", prompt="p")
    rep.complete(role="fix", system="s", prompt="p")  # cached: still under the token budget
    assert rep.tokens == 0


def test_usage_log_and_estimated_tokens(tmp_path: Path) -> None:
    sink = ListUsageSink()
    prov = StubProvider([ProviderReply("x" * 40)])  # provider reported no token counts
    _client("record", tmp_path, prov, sink=sink).complete(role="explain", system="s", prompt="p")
    _client("replay", tmp_path, sink=sink).complete(role="explain", system="s", prompt="p")
    live, cached = sink.records
    assert (live.role, live.model, live.cached, live.estimated) == ("explain", MODEL, False, True)
    assert live.tokens_out == 10
    assert cached.cached is True and len(cached.prompt_hash) == 64


def test_make_client_modes(tmp_path: Path) -> None:
    assert isinstance(make_client(Settings()), FakeLLM)
    base: dict[str, Any] = {"cache_dir": tmp_path, "llm_provider": "stub", "llm_model": "model-1"}
    assert isinstance(make_client(Settings(llm_mode="replay", **base)), LLMClient)
    with pytest.raises(ConfigError):
        make_client(Settings(llm_mode="replay", cache_dir=tmp_path))
    with pytest.raises(ConfigError):  # no vendor implemented yet (D-001)
        make_client(Settings(llm_mode="live", llm_api_key="k", **base))
    live = make_client(Settings(llm_mode="live", llm_api_key="k", **base), provider=StubProvider())
    assert live.complete(role="fix", system="s", prompt="p").text == "echo:p"


def test_provider_calls_are_spaced_out(tmp_path: Path) -> None:
    """Free tiers rate-limit per minute: the client waits between live calls, never on cache hits."""
    slept: list[float] = []
    now = [0.0]

    def clock() -> float:
        return now[0]

    def sleep(seconds: float) -> None:
        slept.append(seconds)
        now[0] += seconds

    client = CachingClient(
        mode="record",
        model_id=MODEL,
        provider=StubProvider(),
        cache=ResponseCache(tmp_path, MODEL),
        min_interval_s=5.0,
        sleep=sleep,
        clock=clock,
    )
    client.complete(role="explain", system="s", prompt="a")
    client.complete(role="explain", system="s", prompt="b")
    client.complete(role="explain", system="s", prompt="c")
    assert slept == [5.0, 5.0]


class _JsonAwareProvider:
    """Records the JSON shape it was asked for; declares JSON support like Gemini or OpenAI do."""

    name = "stub"
    model = "stub-model"
    supports_json_mode = True

    def __init__(self) -> None:
        self.shapes: list[str | None] = []

    def complete(
        self,
        *,
        system: str,
        prompt: str,
        temperature: float,
        seed: int | None,
        timeout_s: float,
        json_shape: str | None = None,
    ) -> ProviderReply:  # noqa: E501
        self.shapes.append(json_shape)
        return ProviderReply(text="{}")


class _PlainProvider:
    """Like the Zhipu/GLM and Anthropic providers: no JSON mode, and no json_shape argument at all."""

    name = "plain"
    model = "plain-model"

    def __init__(self) -> None:
        self.calls = 0

    def complete(
        self, *, system: str, prompt: str, temperature: float, seed: int | None, timeout_s: float
    ) -> ProviderReply:  # noqa: E501
        self.calls += 1
        return ProviderReply(text="{}")


def test_json_mode_only_for_roles_that_parse_json(tmp_path: Path) -> None:
    prov = _JsonAwareProvider()
    client = _client("live", tmp_path, prov)  # type: ignore[arg-type]
    client.complete(role="fix", system="Reply with ONLY one JSON object", prompt="p1")
    client.complete(role="attack", system="Reply with ONLY a JSON array of strings", prompt="p2")
    client.complete(role="ingest", system="Answer with one JSON object only", prompt="p3")
    client.complete(role="explain", system="Explain in plain words, JSON not needed", prompt="p4")
    client.complete(role="agent", system="You are an assistant", prompt="p5")
    client.complete(role="fix", system="no format stated", prompt="p6")
    assert prov.shapes == ["object", "array", "object", None, None, None]


def test_providers_without_json_mode_get_the_same_request_as_before(tmp_path: Path) -> None:
    prov = _PlainProvider()
    client = _client("live", tmp_path, prov)  # type: ignore[arg-type]
    client.complete(role="fix", system="Reply with ONLY one JSON object", prompt="p")
    assert prov.calls == 1  # it would raise TypeError if json_shape were passed
