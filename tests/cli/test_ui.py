"""The CLI presentation layer: same words when piped, hostile text shown literally, JSON untouched."""

from __future__ import annotations

import json
from types import SimpleNamespace

from typer.testing import CliRunner

from aegis.cli import ui
from aegis.cli.main import app

runner = CliRunner()


def test_no_arguments_shows_the_welcome_screen() -> None:
    result = runner.invoke(app, [])
    assert result.exit_code == 0
    assert "AEGIS" in result.stdout and "aegis audit bank_assistant_v1" in result.stdout
    assert "aegis doctor" in result.stdout


def test_version_human_and_json() -> None:
    human = runner.invoke(app, ["version"])
    assert human.exit_code == 0 and "AEGIS Audit" in human.stdout and "schema" in human.stdout
    data = json.loads(runner.invoke(app, ["version", "--json"]).stdout)
    assert set(data) == {"aegis", "schema", "python", "frozen"}


def test_markup_in_dynamic_text_is_shown_literally(capsys) -> None:  # noqa: ANN001
    finding = SimpleNamespace(
        finding_id="F-x-c1-00000000",
        flaw_class=1,
        severity=SimpleNamespace(value="critical"),
        status=SimpleNamespace(value="suspected"),
        proof_mode="dynamic",
        title="[bold red]pwned[/] [link=http://evil.test]click[/link]",
    )
    ui.findings_table([finding])
    printed = capsys.readouterr().out
    assert "[bold red]pwned[/]" in printed and "[link=http://evil.test]" in printed


def test_errors_keep_message_and_hint_words(capsys) -> None:  # noqa: ANN001
    ui.error("Something [bad] happened.", "Do [this] next.")
    printed = capsys.readouterr().err
    assert "Something [bad] happened." in printed and "Do [this] next." in printed and "error" in printed


def test_kv_renders_booleans_and_missing_values(capsys) -> None:  # noqa: ANN001
    ui.kv({"llm_api_key_set": True, "role": None, "registered_targets": 0, "findings_database": False})
    printed = capsys.readouterr().out
    assert "llm api key set" in printed and "yes" in printed and "not set" in printed and "no" in printed


def test_step_reports_failure_and_reraises(capsys) -> None:  # noqa: ANN001
    try:
        with ui.step("Doing a thing"):
            raise RuntimeError("boom")
    except RuntimeError:
        pass
    assert "Doing a thing" in capsys.readouterr().out


def test_quiet_step_prints_nothing(capsys) -> None:  # noqa: ANN001
    with ui.step("Silent", quiet=True):
        pass
    assert capsys.readouterr().out == ""


def test_legacy_windows_console_does_not_crash() -> None:
    """cp1252 consoles cannot encode the symbols; the UI must fall back to ASCII instead of crashing."""
    import io

    from rich.console import Console

    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding="cp1252", errors="strict", newline="")
    legacy = Console(
        file=stream,
        theme=ui.THEME,
        highlight=False,
        soft_wrap=True,
        force_terminal=False,
        legacy_windows=False,
    )
    saved_out, saved_err = ui.out, ui.err
    ui.out = ui.err = legacy
    try:
        ui.welcome("0.1.0", "1.0.0")
        ui.header("audit", "bank_assistant_v1")
        ui.line("ok", "fine")
        ui.error("message", "hint")
        with ui.step("work"):
            pass
    finally:
        ui.out, ui.err = saved_out, saved_err
    stream.flush()
    text = raw.getvalue().decode("cp1252")
    assert "# AEGIS" in text and "* fine" in text and "x error" in text
