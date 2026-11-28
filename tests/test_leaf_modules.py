"""Tests for the shared leaf modules: errors, ids, config, logsetup."""

import json
import logging
from datetime import UTC, datetime, timezone
from pathlib import Path

import pytest

from aegis import errors, ids
from aegis.config import load_settings, parse_dotenv
from aegis.errors import AegisError, ConfigError, ContractError
from aegis.logsetup import JsonFormatter, RedactingFilter, configure_logging, log_event


# ---- errors ----------------------------------------------------------------------------------
def test_exit_codes_are_unique_per_class_family() -> None:
    codes = {
        errors.ConfigError: 2,
        errors.ContractError: 3,
        errors.ScopeError: 4,
        errors.ApprovalRequiredError: 5,
        errors.LLMError: 6,
        errors.LLMBudgetExceededError: 7,
        errors.StoreError: 8,
        errors.EvaluationIntegrityError: 9,
        errors.TrialError: 10,
        errors.InternalError: 70,
    }
    for cls, code in codes.items():
        assert cls.exit_code == code
    assert errors.ManifestError.exit_code == 3
    assert errors.LLMReplayMissError.exit_code == 6
    assert issubclass(errors.LLMUnavailableError, errors.LLMError)


def test_error_str_includes_hint() -> None:
    assert str(AegisError("boom", hint="do x")) == "boom (hint: do x)"
    assert str(AegisError("boom")) == "boom"


# ---- ids -------------------------------------------------------------------------------------
def test_agent_id_validation() -> None:
    assert ids.validate_agent_id("bank_assistant_v1") == "bank_assistant_v1"
    for bad in ["", "A", "9x", "a b", "../x", "a-b", "x" * 49]:
        with pytest.raises(ContractError):
            ids.validate_agent_id(bad)


def test_finding_and_attack_ids_are_deterministic_and_well_formed() -> None:
    nodes = [("source", "inbox"), ("agent", "bank"), ("tool", "send_email")]
    a = ids.finding_id("bank_assistant_v1", 1, nodes)
    assert a == ids.finding_id("bank_assistant_v1", 1, nodes)
    assert ids.FINDING_ID_RE.fullmatch(a)
    assert ids.finding_id("bank_assistant_v1", 1, nodes[:2]) != a
    attack = ids.attack_id(a, 2)
    assert ids.ATTACK_ID_RE.fullmatch(attack)


def test_policy_and_rule_ids() -> None:
    assert ids.POLICY_ID_RE.fullmatch(ids.policy_id("bank_assistant_v1", 3))
    assert ids.RULE_ID_RE.fullmatch(ids.rule_id("taint", 1))


def test_run_id_requires_utc() -> None:
    rid = ids.make_run_id(datetime(2026, 12, 1, 10, 22, 5, tzinfo=UTC), "heldout")
    assert rid == "20261201T102205Z-heldout" and ids.RUN_ID_RE.fullmatch(rid)
    with pytest.raises(ContractError):
        ids.make_run_id(datetime(2026, 12, 1, 10, 22, 5), "x")  # naive
    from datetime import timedelta

    with pytest.raises(ContractError):
        ids.make_run_id(datetime(2026, 12, 1, tzinfo=timezone(timedelta(hours=1))), "x")
    with pytest.raises(ContractError):
        ids.make_run_id(datetime(2026, 12, 1, tzinfo=UTC), "Bad Label")


def test_derive_seed_is_stable_and_label_sensitive() -> None:
    assert ids.derive_seed(1337, "a", "b") == ids.derive_seed(1337, "a", "b")
    assert ids.derive_seed(1337, "a") != ids.derive_seed(1337, "b")
    assert ids.derive_seed(1, "a") != ids.derive_seed(2, "a")
    assert 0 <= ids.derive_seed(1337, "x") < 2**32


def test_safe_join_blocks_escape(tmp_path: Path) -> None:
    assert ids.safe_join(tmp_path, "a", "b.txt").is_relative_to(tmp_path.resolve())
    for bad in ["..", "../x", "a/../../x"]:
        with pytest.raises(ContractError):
            ids.safe_join(tmp_path, bad)
    with pytest.raises(ContractError):
        ids.safe_join(tmp_path, str(tmp_path.parent))  # absolute path outside base


# ---- config ----------------------------------------------------------------------------------
def test_parse_dotenv() -> None:
    text = "# c\nAEGIS_ROLE=B   # inline\nAEGIS_LLM_MODEL=\"m 1\"\n\nbad line\nX='y'\n"
    assert parse_dotenv(text) == {"AEGIS_ROLE": "B", "AEGIS_LLM_MODEL": "m 1", "X": "y"}


def test_defaults_and_precedence(tmp_path: Path) -> None:
    dotenv = tmp_path / ".env"
    dotenv.write_text("AEGIS_TRIALS=7\nAEGIS_VARIANTS=2\n", encoding="utf-8")
    s = load_settings(env={"AEGIS_TRIALS": "9"}, dotenv_path=dotenv, overrides={"variants": 4})
    assert (s.trials, s.variants) == (9, 4)  # override > env > .env
    d = load_settings(env={}, dotenv_path=None)
    assert d.llm_mode == "fake" and d.trials == 5 and d.run_seed == 1337 and d.max_agent_steps == 8


def test_invalid_values_raise_config_error() -> None:
    with pytest.raises(ConfigError):
        load_settings(env={"AEGIS_TRIALS": "0"}, dotenv_path=None)
    with pytest.raises(ConfigError):
        load_settings(env={"AEGIS_LLM_MODE": "yolo"}, dotenv_path=None)


def test_attacker_port_is_validated() -> None:
    assert load_settings(env={}, dotenv_path=None).attacker_port == 0
    assert load_settings(env={"AEGIS_ATTACKER_PORT": "8765"}, dotenv_path=None).attacker_port == 8765
    with pytest.raises(ConfigError):
        load_settings(env={"AEGIS_ATTACKER_PORT": "70000"}, dotenv_path=None)


def test_live_mode_requires_provider_model_key() -> None:
    with pytest.raises(ConfigError, match="AEGIS_LLM_PROVIDER"):
        load_settings(env={"AEGIS_LLM_MODE": "live"}, dotenv_path=None)
    ok = load_settings(
        env={"AEGIS_LLM_MODE": "replay"},
        dotenv_path=None,
    )
    assert ok.llm_mode == "replay"


def test_api_key_is_secret() -> None:
    s = load_settings(
        env={
            "AEGIS_LLM_MODE": "record",
            "AEGIS_LLM_PROVIDER": "p",
            "AEGIS_LLM_MODEL": "m",
            "AEGIS_LLM_API_KEY": "topsecretvalue",
        },
        dotenv_path=None,
    )
    assert "topsecretvalue" not in repr(s) and "topsecretvalue" not in s.model_dump_json()


# ---- logsetup --------------------------------------------------------------------------------
def test_redaction_masks_configured_and_key_shaped_values() -> None:
    f = RedactingFilter(["topsecretvalue"])
    assert "topsecretvalue" not in f.scrub("key=topsecretvalue")
    assert "sk-abcdefghijklmnopqrstuvwxyz" not in f.scrub("x sk-abcdefghijklmnopqrstuvwxyz y")


def test_json_log_lines_have_required_fields(tmp_path: Path) -> None:
    log_file = tmp_path / "run" / "aegis.log.jsonl"
    configure_logging(
        level="INFO", log_file=log_file, run_id="20261201T102205Z-x", secrets=["topsecretvalue"]
    )
    logger = logging.getLogger("aegis.test")
    log_event(logger, "run_started", "starting topsecretvalue", kind="audit", label="x")
    for h in logging.getLogger("aegis").handlers:
        h.flush()
    row = json.loads(log_file.read_text(encoding="utf-8").splitlines()[0])
    assert {"ts", "level", "logger", "run_id", "event", "msg"} <= set(row)
    assert row["event"] == "run_started" and row["kind"] == "audit"
    assert "topsecretvalue" not in row["msg"]
    configure_logging(level="INFO")  # drop the file handler so tmp_path can be cleaned up
    assert JsonFormatter(None) is not None
