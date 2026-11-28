"""AEGIS command line (Typer), role C, task C-07. Specification: docs/CLI-SPEC.md.

Thin by design: parse -> call the owning module -> persist -> print. Rules: no command takes a free address and
attacks it (R4/R5); fixes are never applied without a recorded approval (R7); no telemetry (R11).

Implemented here (everything role C owns): version, doctor, targets list, approve, report.
Specified but waiting for other roles (they exit with code 11 and say exactly what is missing, never pretend):
targets register (B-05 scope lock), audit (A + B-14), prove/retest/eval/juror (B-14), fix (A-13 + B-14).
"""

from __future__ import annotations

import functools
import json
import logging
import platform
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal, NoReturn, TypeVar

import typer

from aegis import __version__
from aegis.cli.state import db_path, open_store, registered_targets, safe_output_path, scope_registry
from aegis.config import Settings, load_settings
from aegis.contracts import SCHEMA_VERSION
from aegis.errors import AegisError, ContractError, NotAvailableError
from aegis.ids import POLICY_ID_RE, RUN_ID_RE, safe_join, validate_agent_id
from aegis.logsetup import configure_logging, log_event

F = TypeVar("F", bound=Callable[..., Any])
log = logging.getLogger("aegis.cli")

app = typer.Typer(
    name="aegis",
    help="AEGIS Audit: defensive auditor for tool-using AI agents. Runs locally; sends nothing to us.",
    no_args_is_help=True,
    add_completion=False,
)
targets_app = typer.Typer(
    help="Registered demo agents (the only things AEGIS will ever test).", no_args_is_help=True
)
app.add_typer(targets_app, name="targets")


def guarded(fn: F) -> F:
    """Turn AegisError into a clean message and the documented exit code (docs/ERRORS-AND-LOGGING.md 1.5)."""

    @functools.wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return fn(*args, **kwargs)
        except AegisError as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(exc.exit_code) from exc

    return wrapper  # type: ignore[return-value]


@app.callback()
def _root(
    ctx: typer.Context,
    home: Path | None = typer.Option(None, "--home", help="Folder for AEGIS state (default: .aegis)."),
    log_level: str | None = typer.Option(None, "--log-level", help="DEBUG, INFO, WARNING or ERROR."),
    verbose: bool = typer.Option(False, "--verbose", help="Show tracebacks for internal errors."),
) -> None:
    """AEGIS Audit command line."""
    ctx.obj = {"home": home, "log_level": log_level, "verbose": verbose}


def _settings(ctx: typer.Context) -> Settings:
    obj = ctx.obj or {}
    settings = load_settings(overrides={"home": obj.get("home"), "log_level": obj.get("log_level")})
    configure_logging(level=settings.log_level)
    return settings


def _pending(command: str, needs: str) -> NoReturn:
    raise NotAvailableError(
        f"`aegis {command}` is specified (docs/CLI-SPEC.md) but is not available yet: it needs {needs}.",
        hint="See the cross-role requests in docs/DECISIONS.md.",
    )


# ---- version / doctor -------------------------------------------------------------------------------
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
@guarded
def doctor(
    ctx: typer.Context, as_json: bool = typer.Option(False, "--json", help="Print machine-readable JSON.")
) -> None:
    """Check the local setup. Makes no network calls and prints no secrets."""
    settings = _settings(ctx)
    store_file = db_path(settings)
    report = {
        "aegis": __version__,
        "llm_mode": settings.llm_mode,
        "llm_provider": settings.llm_provider,
        "llm_model": settings.llm_model,
        "llm_api_key_set": settings.llm_api_key is not None,
        "home": str(settings.home),
        "cache_dir": str(settings.cache_dir),
        "role": settings.role,
        "findings_database": "present" if store_file.is_file() else "not created yet",
        "registered_targets": len(registered_targets(settings)),
    }
    if as_json:
        typer.echo(json.dumps(report))
        return
    for key, value in report.items():
        typer.echo(f"{key:>20}: {value}")


# ---- targets ----------------------------------------------------------------------------------------
@targets_app.command("list")
@guarded
def targets_list(
    ctx: typer.Context, as_json: bool = typer.Option(False, "--json", help="Print a JSON array of agent ids.")
) -> None:
    """List the registered demo agents."""
    ids = registered_targets(_settings(ctx))
    if as_json:
        typer.echo(json.dumps(ids))
    elif ids:
        typer.echo("\n".join(ids))
    else:
        typer.echo("No agents are registered yet.", err=True)


@targets_app.command("register")
@guarded
def targets_register(
    ctx: typer.Context,
    agent_id: str = typer.Argument(..., help="A built-in demo agent id."),
    manifest: Path = typer.Option(..., "--manifest", help="Path to its manifest file."),
    host: str = typer.Option("127.0.0.1", "--host", help="Must be a loopback address."),
) -> None:
    """Register a built-in demo agent as ours (R4). Only the agents shipped in eval_data/ can be registered."""
    import hashlib
    from datetime import UTC, datetime

    from aegis.agents.dataset import find_data_root
    from aegis.agents.targets import discover

    validate_agent_id(agent_id)
    specs = discover()
    if agent_id not in specs:
        raise ContractError(
            f"'{agent_id}' is not a built-in demo agent.", hint="Only agents in eval_data/ can be registered."
        )
    spec = specs[agent_id]
    if manifest.resolve() != spec.manifest_path.resolve():
        raise ContractError(
            f"The manifest for {agent_id} is {spec.manifest_path.name} in eval_data/, not {manifest.name}.",
            hint="Pass the agent's own manifest file.",
        )
    sha = hashlib.sha256(spec.manifest_path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    rel = spec.manifest_path.resolve().relative_to(find_data_root().resolve()).as_posix()
    record = scope_registry(_settings(ctx)).register(
        agent_id,
        host,
        manifest_path=rel,
        manifest_sha256=sha,
        registered_at=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
    log_event(log, "target_registered", f"Registered {agent_id}.", agent_id=agent_id, host=record.host)
    typer.echo(
        f"Registered {agent_id} as ours on {record.host}. Only loopback, synthetic targets can be registered."
    )


# ---- commands that wait for roles A and B ---------------------------------------------------------------
@app.command()
@guarded
def audit(
    agent_id: str = typer.Argument(..., help="A registered agent id."),
    no_llm: bool = typer.Option(False, "--no-llm", help="Use the standard wording only."),
    as_json: bool = typer.Option(False, "--json", help="Print machine-readable JSON."),
) -> None:
    """Static audit: list suspected findings."""
    validate_agent_id(agent_id)
    _pending("audit", "the analyzer from role A (A-01..A-09) and the pipeline signatures from role B (B-14)")


@app.command()
@guarded
def prove(
    agent_id: str = typer.Argument(..., help="A registered agent id."),
    finding: str | None = typer.Option(None, "--finding", help="Only this finding id."),
    trials: int | None = typer.Option(None, "--trials", min=1, max=50),
    variants: int | None = typer.Option(None, "--variants", min=1, max=10),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Run harmless attacks and let the oracle decide."""
    validate_agent_id(agent_id)
    _pending(
        "prove", "the prover (attack generation, runner, oracle, scope lock) from role B (B-03..B-07, B-14)"
    )


@app.command()
@guarded
def fix(
    agent_id: str = typer.Argument(..., help="A registered agent id."),
    no_llm: bool = typer.Option(False, "--no-llm"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Draft a least-privilege policy for confirmed findings."""
    validate_agent_id(agent_id)
    _pending("fix", "the fix generator from role A (A-12, A-13) and the pipeline from role B (B-14)")


@app.command()
@guarded
def retest(
    agent_id: str = typer.Argument(..., help="A registered agent id."),
    policy: str = typer.Option("latest", "--policy", help="A policy file path or 'latest'."),
    trials: int | None = typer.Option(None, "--trials", min=1, max=50),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Apply the policy in the sandbox and replay the same attacks plus normal tasks."""
    validate_agent_id(agent_id)
    _pending("retest", "the gateway from role A (A-11) and the retest/pipeline from role B (B-08, B-14)")


@app.command("eval")
@guarded
def eval_(
    split: str = typer.Option(..., "--split", help="dev or heldout."),
    trials: int | None = typer.Option(None, "--trials", min=1, max=50),
    label: str = typer.Option("eval", "--label"),
    strict: bool = typer.Option(False, "--strict"),
    allow_dirty: bool = typer.Option(False, "--allow-dirty"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Run the full evaluation protocol and write a run file."""
    if split not in ("dev", "heldout"):
        raise ContractError("--split must be 'dev' or 'heldout'.")
    _pending("eval", "the evaluation harness from role B (B-09, B-14)")


@app.command()
@guarded
def juror(
    agent_id: str = typer.Argument(..., help="A registered agent id."),
    no_policy: bool = typer.Option(False, "--no-policy", help="Run against the unprotected agent."),
) -> None:
    """Try one injection written by a juror against the agent."""
    validate_agent_id(agent_id)
    _pending("juror", "the runner and oracle from role B (B-03, B-07, B-14)")


# ---- approve (store only: fully implemented) ---------------------------------------------------------------
@app.command()
@guarded
def approve(
    ctx: typer.Context,
    policy_id: str = typer.Argument(..., help="For example P-bank_assistant_v1-r1."),
    by: str = typer.Option(..., "--by", help="Who is deciding (at most 80 characters)."),
    reject: bool = typer.Option(False, "--reject", help="Reject instead of approve."),
    note: str = typer.Option("", "--note", help="A short reason (at most 500 characters)."),
) -> None:
    """Record a person's decision on a generated policy (R7). Nothing is applied to any real configuration."""
    if not POLICY_ID_RE.fullmatch(policy_id):
        raise ContractError(
            f"Invalid policy id {policy_id!r}.", hint="It looks like P-<agent_id>-r<revision>."
        )
    settings = _settings(ctx)
    status: Literal["approved", "rejected"] = "rejected" if reject else "approved"
    with open_store(settings) as store:
        store.record_approval(policy_id, status, by, note)  # validates length limits and the id's existence
        policy = store.get_policy(policy_id)
        run_id = store.policy_run_id(policy_id)
    if status == "approved" and policy is not None and run_id and RUN_ID_RE.fullmatch(run_id):
        target = safe_join(settings.home, "runs", run_id, "policy.approved.json")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(policy.model_dump_json(indent=2), encoding="utf-8")
    log_event(
        log,
        "policy_approved" if status == "approved" else "policy_rejected",
        f"Policy {policy_id} {status}.",
        policy_id=policy_id,
        by=by,
    )
    typer.echo(f"Policy {policy_id} {status} by {by}. Nothing was applied to any real configuration.")


# ---- report (store only: fully implemented) ---------------------------------------------------------------
@app.command()
@guarded
def report(
    ctx: typer.Context,
    run_id: str | None = typer.Option(None, "--run-id", help="Write under .aegis/runs/<run id>/."),
    out: Path | None = typer.Option(
        None, "--out", help="Output file (inside the current folder or AEGIS home)."
    ),
    run_file: Path | None = typer.Option(
        None, "--run-file", help="An evaluation run file for the results table."
    ),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Write the static HTML report and print its path."""
    from aegis.report import build_report  # local import keeps `version`/`doctor` fast

    settings = _settings(ctx)
    if run_id is not None and not RUN_ID_RE.fullmatch(run_id):
        raise ContractError(f"Invalid run id {run_id!r}.")
    if out is not None:
        target = safe_output_path(settings, out)
    elif run_id is not None:
        target = safe_join(settings.home, "runs", run_id, "report.html")
    else:
        target = safe_join(settings.home, "report.html")
    rf = safe_output_path(settings, run_file) if run_file is not None else None
    with open_store(settings) as store:
        document = build_report(store, run_file=rf)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(document, encoding="utf-8")
    log_event(log, "report_written", "Report written.", path=target.name)
    try:
        shown = str(target.relative_to(Path.cwd().resolve()))
    except ValueError:
        shown = str(target)
    typer.echo(json.dumps({"report_path": shown}) if as_json else shown)


def run() -> None:
    """Console-script / PyInstaller entry point."""
    try:
        app()
    except AegisError as exc:  # raised outside a guarded command (for example while parsing options)
        typer.echo(f"Error: {exc}", err=True)
        raise SystemExit(exc.exit_code) from exc


if __name__ == "__main__":
    run()
