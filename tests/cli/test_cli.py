"""CLI commands owned by role C (docs/CLI-SPEC.md). Runs the real Typer app in a temp AEGIS home."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from aegis.cli.main import app
from aegis.store import Store
from tests.store.builders import AGENT, populated_store

runner = CliRunner()


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    for var in ("AEGIS_HOME", "AEGIS_LLM_MODE", "AEGIS_LLM_API_KEY", "AEGIS_ROLE"):
        monkeypatch.delenv(var, raising=False)
    return tmp_path / ".aegis"


def invoke(home: Path, *args: str):  # noqa: ANN201
    return runner.invoke(app, ["--home", str(home), *args])


def seed_db(home: Path) -> None:
    home.mkdir(parents=True, exist_ok=True)
    s = populated_store(str(home / "aegis.sqlite"))
    s.close()


def test_version_json() -> None:
    result = runner.invoke(app, ["version", "--json"])
    assert result.exit_code == 0 and json.loads(result.stdout)["schema"]


def test_doctor_reports_state_and_never_prints_the_key(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AEGIS_LLM_MODE", "record")
    monkeypatch.setenv("AEGIS_LLM_PROVIDER", "p")
    monkeypatch.setenv("AEGIS_LLM_MODEL", "m")
    monkeypatch.setenv("AEGIS_LLM_API_KEY", "super-secret-value-123")
    result = invoke(home, "doctor", "--json")
    assert result.exit_code == 0
    assert "super-secret-value-123" not in result.output
    data = json.loads(result.stdout)
    assert (
        data["llm_api_key_set"] is True
        and data["findings_database"] == "not created yet"
        and data["registered_targets"] == 0
    )


def test_doctor_bad_config_exits_2(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AEGIS_TRIALS", "0")
    assert invoke(home, "doctor").exit_code == 2


def test_targets_list_variants(home: Path) -> None:
    assert invoke(home, "targets", "list", "--json").stdout.strip() == "[]"
    home.mkdir()
    (home / "targets.json").write_text(json.dumps({"targets": {"b_agent": {}, AGENT: {}}}), encoding="utf-8")
    assert json.loads(invoke(home, "targets", "list", "--json").stdout) == ["b_agent", AGENT]
    assert invoke(home, "targets", "list").stdout.split() == ["b_agent", AGENT]
    (home / "targets.json").write_text(json.dumps({"targets": {"../evil": {}}}), encoding="utf-8")
    assert invoke(home, "targets", "list").exit_code == 3
    (home / "targets.json").write_text("{broken", encoding="utf-8")
    assert invoke(home, "targets", "list").exit_code == 3


@pytest.mark.parametrize(
    "args,needs",
    [
        (["audit", AGENT], "role A"),
        (["prove", AGENT], "role B"),
        (["fix", AGENT], "role A"),
        (["retest", AGENT], "role A"),
        (["eval", "--split", "dev"], "role B"),
        (["juror", AGENT], "role B"),
        (["targets", "register", AGENT, "--manifest", "x.yaml"], "role B"),
    ],
)
def test_commands_that_wait_for_other_roles_say_so(home: Path, args: list[str], needs: str) -> None:
    result = invoke(home, *args)
    assert result.exit_code == 11
    assert needs in result.output and "not available yet" in result.output


def test_inputs_are_validated_before_anything_else(home: Path) -> None:
    assert invoke(home, "audit", "../etc/passwd").exit_code == 3
    assert invoke(home, "prove", "http://10.0.0.5").exit_code == 3
    assert invoke(home, "eval", "--split", "everything").exit_code == 3
    assert invoke(home, "targets", "register", "Bad Id", "--manifest", "x").exit_code == 3


def test_approve_records_decision_and_writes_the_approved_policy(home: Path) -> None:
    seed_db(home)
    result = invoke(home, "approve", f"P-{AGENT}-r1", "--by", "Moetaz", "--note", "looks right")
    assert (
        result.exit_code == 0
        and "approved by Moetaz" in result.stdout
        and "Nothing was applied" in result.stdout
    )
    with Store(home / "aegis.sqlite") as s:
        policy = s.get_policy(f"P-{AGENT}-r1")
    assert (
        policy is not None and policy.admin.status.value == "approved" and policy.admin.decided_by == "Moetaz"
    )
    approved = home / "runs" / "20261201T102205Z-audit" / "policy.approved.json"
    assert json.loads(approved.read_text(encoding="utf-8"))["policy_id"] == f"P-{AGENT}-r1"


def test_reject_writes_no_approved_file(home: Path) -> None:
    seed_db(home)
    assert invoke(home, "approve", f"P-{AGENT}-r1", "--by", "Moetaz", "--reject").exit_code == 0
    assert not (home / "runs").exists()
    with Store(home / "aegis.sqlite") as s:
        policy = s.get_policy(f"P-{AGENT}-r1")
    assert policy is not None and policy.admin.status.value == "rejected"


def test_approve_refuses_bad_input(home: Path) -> None:
    assert invoke(home, "approve", f"P-{AGENT}-r1", "--by", "x").exit_code == 3  # no database yet
    seed_db(home)
    assert invoke(home, "approve", "not-a-policy", "--by", "x").exit_code == 3
    assert invoke(home, "approve", f"P-{AGENT}-r3", "--by", "x").exit_code == 3  # unknown policy
    assert invoke(home, "approve", f"P-{AGENT}-r1", "--by", "x" * 81).exit_code == 3
    assert invoke(home, "approve", f"P-{AGENT}-r1", "--by", "x", "--note", "n" * 501).exit_code == 3


def test_report_writes_default_and_named_locations(home: Path) -> None:
    seed_db(home)
    default = invoke(home, "report")
    assert default.exit_code == 0 and (home / "report.html").is_file()
    named = invoke(home, "report", "--run-id", "20261201T102205Z-audit", "--json")
    path = json.loads(named.stdout)["report_path"]
    assert path.endswith("report.html") and "20261201T102205Z-audit" in path
    text = (home / "runs" / "20261201T102205Z-audit" / "report.html").read_text(encoding="utf-8")
    assert "Confirmed: the oracle saw it happen" in text and "<script" not in text


def test_report_output_path_is_confined(home: Path, tmp_path: Path) -> None:
    seed_db(home)
    assert invoke(home, "report", "--out", "out/report.html").exit_code == 0
    outside = tmp_path.parent / "elsewhere.html"
    result = invoke(home, "report", "--out", str(outside))
    assert result.exit_code == 3 and not outside.exists()
    assert invoke(home, "report", "--run-id", "../../x").exit_code == 3


def test_report_without_database_exits_3(home: Path) -> None:
    assert invoke(home, "report").exit_code == 3
