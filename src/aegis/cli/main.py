"""AEGIS command line (Typer). MINIMAL SCAFFOLD so the .exe and CI smoke tests have something real to run.

Role C (plans/03 C-07) extends this with targets/audit/prove/fix/retest/approve/report/eval/juror per
docs/CLI-SPEC.md. Rules: no command takes a free address and attacks it (R4/R5); no telemetry (R11).
"""

from __future__ import annotations

import json
import platform
import sys

import typer

from aegis import __version__
from aegis.config import load_settings
from aegis.contracts import SCHEMA_VERSION
from aegis.errors import AegisError

app = typer.Typer(
    name="aegis",
    help="AEGIS Audit: defensive auditor for tool-using AI agents. Runs locally; sends nothing to us.",
    no_args_is_help=True,
    add_completion=False,
)


@app.callback()
def _root() -> None:
    """AEGIS Audit command line."""


@app.command()
def version(as_json: bool = typer.Option(False, "--json", help="Print machine-readable JSON.")) -> None:
    """Print the AEGIS version and schema version."""
    info = {
        "aegis": __version__,
        "schema": SCHEMA_VERSION,
        "python": platform.python_version(),
        "frozen": getattr(sys, "frozen", False),
    }
    typer.echo(json.dumps(info) if as_json else f"AEGIS Audit {__version__} (schema {SCHEMA_VERSION})")


@app.command()
def doctor(as_json: bool = typer.Option(False, "--json", help="Print machine-readable JSON.")) -> None:
    """Check the local setup. Makes no network calls and prints no secrets."""
    try:
        settings = load_settings()
    except AegisError as exc:
        typer.echo(f"Configuration problem: {exc}", err=True)
        raise typer.Exit(exc.exit_code) from exc
    report = {
        "aegis": __version__,
        "llm_mode": settings.llm_mode,
        "llm_provider": settings.llm_provider,
        "llm_model": settings.llm_model,
        "llm_api_key_set": settings.llm_api_key is not None,
        "home": str(settings.home),
        "cache_dir": str(settings.cache_dir),
        "role": settings.role,
    }
    if as_json:
        typer.echo(json.dumps(report))
        return
    for key, value in report.items():
        typer.echo(f"{key:>16}: {value}")


def run() -> None:
    """Console-script / PyInstaller entry point: converts AegisError into a clean exit code."""
    try:
        app()
    except AegisError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise SystemExit(exc.exit_code) from exc


if __name__ == "__main__":
    run()
