"""B-01a: FakeLLM is a deterministic LLMClient and fails loudly on unscripted calls."""

import pytest

from aegis.errors import LLMReplayMissError
from aegis.llm import FAKE_MODEL, FakeLLM, prompt_key
from aegis.ports import LLMClient


def test_is_an_llm_client() -> None:
    assert isinstance(FakeLLM(), LLMClient)


def test_exact_key_beats_role_and_default() -> None:
    key = FakeLLM.key_for("attack", "sys", "p")
    fake = FakeLLM({key: "exact", "role:attack": "by-role"}, default="dflt")
    assert fake.complete(role="attack", system="sys", prompt="p").text == "exact"
    assert fake.complete(role="attack", system="sys", prompt="other").text == "by-role"
    assert fake.complete(role="explain", system="sys", prompt="p").text == "dflt"


def test_deterministic_and_reports_fake_model() -> None:
    fake = FakeLLM(default="x")
    a = fake.complete(role="fix", system="s", prompt="p", seed=1)
    b = fake.complete(role="fix", system="s", prompt="p", seed=1)
    assert a == b
    assert a.model == FAKE_MODEL and a.cached is False


def test_unscripted_call_raises_instead_of_guessing() -> None:
    with pytest.raises(LLMReplayMissError):
        FakeLLM().complete(role="attack", system="s", prompt="p")


def test_callable_entries_and_call_log() -> None:
    fake = FakeLLM({"role:agent": lambda system, prompt: prompt.upper()})
    assert fake.complete(role="agent", system="s", prompt="abc", seed=7).text == "ABC"
    assert len(fake.calls) == 1
    assert fake.calls[0].seed == 7 and fake.calls[0].role == "agent"


def test_key_depends_on_every_field_and_is_stable() -> None:
    base = dict(role="attack", model="m", system="s", prompt="p", temperature=0.0, seed=1)
    k = prompt_key(**base)  # type: ignore[arg-type]
    assert k == prompt_key(**base)  # type: ignore[arg-type]
    assert len(k) == 64
    for field, value in [
        ("role", "fix"),
        ("model", "n"),
        ("system", "t"),
        ("prompt", "q"),
        ("temperature", 0.5),
        ("seed", 2),
    ]:
        assert prompt_key(**{**base, field: value}) != k  # type: ignore[arg-type]
    assert prompt_key(**{**base, "seed": None}) != k  # type: ignore[arg-type]
