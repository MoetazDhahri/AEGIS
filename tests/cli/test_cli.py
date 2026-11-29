"""CLI commands owned by role C (docs/CLI-SPEC.md). Runs the real Typer app in a temp AEGIS home."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from aegis.cli.main import app
from aegis.cli.state import attacker_endpoint
from aegis.config import load_settings
from aegis.errors import ConfigError
from aegis.prover.attacker_endpoint import AttackerEndpoint
from aegis.store import Store
from tests.store.builders import AGENT, populated_store

runner = CliRunner()


REPO = Path(__file__).resolve().parents[2]


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    # The tests run from a temp folder. In Docker the package is installed into site-packages, so the data
    # lookup cannot fall back to "the repository next to the code": point it at this checkout explicitly.
    monkeypatch.setattr("aegis.agents.dataset.find_data_root", lambda: REPO)
    monkeypatch.setattr("aegis.agents.targets.find_data_root", lambda: REPO)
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
    ours = {"host": "127.0.0.1", "owner": "ours"}
    (home / "targets.json").write_text(
        json.dumps({"targets": {"b_agent": ours, AGENT: ours}}), encoding="utf-8"
    )
    assert json.loads(invoke(home, "targets", "list", "--json").stdout) == ["b_agent", AGENT]
    assert invoke(home, "targets", "list").stdout.split() == ["b_agent", AGENT]
    # a hand-edited registry can never widen the scope: the scope lock re-validates every entry (R4)
    (home / "targets.json").write_text(
        json.dumps({"targets": {AGENT: {"host": "10.0.0.5", "owner": "ours"}}}), encoding="utf-8"
    )
    assert invoke(home, "targets", "list").exit_code == 4
    (home / "targets.json").write_text(
        json.dumps({"targets": {AGENT: {"host": "127.0.0.1", "owner": "them"}}}), encoding="utf-8"
    )
    assert invoke(home, "targets", "list").exit_code == 4
    (home / "targets.json").write_text("{broken", encoding="utf-8")
    assert invoke(home, "targets", "list").exit_code == 4


def manifest_of(agent_id: str) -> str:
    from aegis.agents.targets import discover

    return str(discover()[agent_id].manifest_path)


def test_register_a_builtin_agent_through_the_scope_lock(home: Path) -> None:
    result = invoke(home, "targets", "register", AGENT, "--manifest", manifest_of(AGENT))
    assert result.exit_code == 0, result.output
    assert "Registered bank_assistant_v1 as ours on 127.0.0.1" in result.stdout
    data = json.loads((home / "targets.json").read_text(encoding="utf-8"))["targets"][AGENT]
    assert data["owner"] == "ours" and data["host"] == "127.0.0.1"
    assert (
        data["manifest_path"] == "eval_data/dev/bank_assistant_v1.yaml" and len(data["manifest_sha256"]) == 64
    )
    assert json.loads(invoke(home, "targets", "list", "--json").stdout) == [AGENT]
    # localhost and ::1 are accepted (canonicalised by the scope lock)
    assert (
        invoke(
            home, "targets", "register", AGENT, "--manifest", manifest_of(AGENT), "--host", "localhost"
        ).exit_code
        == 0
    )


@pytest.mark.parametrize(
    "host",
    ["10.0.0.5", "0.0.0.0", "example.com", "http://127.0.0.1@evil.test", "127.0.0.2"],  # noqa: S104 - refused input, nothing binds
)
def test_register_refuses_anything_but_loopback(home: Path, host: str) -> None:
    result = invoke(home, "targets", "register", AGENT, "--manifest", manifest_of(AGENT), "--host", host)
    assert result.exit_code == 4, (host, result.output)
    assert not (home / "targets.json").exists()


def test_register_refuses_unknown_agents_and_foreign_manifests(home: Path, tmp_path: Path) -> None:
    assert invoke(home, "targets", "register", "not_a_demo_agent", "--manifest", "x.yaml").exit_code == 3
    other = tmp_path / "bank_assistant_v1.yaml"
    other.write_text("agent_id: bank_assistant_v1\nsystem_prompt: p\n", encoding="utf-8")
    assert invoke(home, "targets", "register", AGENT, "--manifest", str(other)).exit_code == 3
    assert not (home / "targets.json").exists()


def test_register_accepts_an_identical_copy_of_the_shipped_manifest(home: Path, tmp_path: Path) -> None:
    # The one-file aegis.exe ships its own eval_data/ in a temporary folder, so users point at another copy.
    shipped = Path(manifest_of(AGENT))
    copy = tmp_path / "copy" / shipped.name
    copy.parent.mkdir()
    copy.write_bytes(
        shipped.read_bytes().replace(b"\n", b"\r\n")
    )  # CRLF from a Windows checkout still matches
    assert invoke(home, "targets", "register", AGENT, "--manifest", str(copy)).exit_code == 0
    edited = tmp_path / "edited.yaml"
    edited.write_bytes(shipped.read_bytes() + b"\n# changed\n")
    assert invoke(home, "targets", "register", AGENT, "--manifest", str(edited)).exit_code == 3


@pytest.mark.parametrize("args,needs", [(["juror", AGENT], "role B")])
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


def test_record_and_replay_need_a_fixed_attacker_port(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in (
        ("AEGIS_LLM_MODE", "record"),
        ("AEGIS_LLM_PROVIDER", "p"),
        ("AEGIS_LLM_MODEL", "m"),
        ("AEGIS_LLM_API_KEY", "not-a-real-key"),
    ):
        monkeypatch.setenv(name, value)
    with pytest.raises(ConfigError, match="attacker port"):
        attacker_endpoint(load_settings(dotenv_path=None))
    monkeypatch.setenv("AEGIS_ATTACKER_PORT", "8765")
    assert isinstance(attacker_endpoint(load_settings(dotenv_path=None)), AttackerEndpoint)


def test_audit_wires_the_real_analyzer_and_store(home: Path) -> None:
    assert invoke(home, "targets", "register", AGENT, "--manifest", manifest_of(AGENT)).exit_code == 0
    result = invoke(home, "audit", AGENT, "--no-llm", "--json")
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["agent_id"] == AGENT and data["findings"]
    assert data["manifest_path"] == f"eval_data/dev/{AGENT}.yaml" and data["report_path"] is None
    assert all(f["status"] == "suspected" for f in data["findings"])
    store = Store(home / "aegis.sqlite")
    try:
        assert {f.finding_id for f in store.list_findings(agent_id=AGENT)} == {
            f["finding_id"] for f in data["findings"]
        }
    finally:
        store.close()
    human = invoke(home, "audit", AGENT, "--no-llm")
    assert human.exit_code == 0 and "aegis prove" in human.stdout


def test_audit_needs_a_registered_target(home: Path) -> None:
    assert invoke(home, "audit", AGENT, "--no-llm").exit_code == 4


def test_prove_without_a_model_fails_loudly(home: Path) -> None:
    assert invoke(home, "targets", "register", AGENT, "--manifest", manifest_of(AGENT)).exit_code == 0
    assert invoke(home, "audit", AGENT, "--no-llm").exit_code == 0
    result = invoke(home, "prove", AGENT, "--trials", "1", "--variants", "1")
    assert result.exit_code == 2
    assert "needs a language model" in result.output
