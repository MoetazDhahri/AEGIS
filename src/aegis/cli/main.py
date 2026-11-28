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
from aegis.errors import AegisError, ConfigError, ContractError, NotAvailableError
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


def _no_llm() -> Any:
    from aegis.cli.deps import no_llm_client

    return no_llm_client()


def _require_model(settings: Settings, command: str) -> None:
    """Dynamic commands cannot run without a model: ``fake`` mode has no scripted client for them."""
    if settings.llm_mode == "fake":
        raise ConfigError(
            f"`aegis {command}` needs a language model, and AEGIS_LLM_MODE=fake has none.",
            hint=(
                "Set AEGIS_LLM_MODE=record (or live) with AEGIS_LLM_PROVIDER, AEGIS_LLM_MODEL and "
                "AEGIS_LLM_API_KEY; see .env.example."
            ),
        )


def _require_no_policies(store: Any, agent_ids: list[str], *, after_retest: bool = False) -> None:
    """Policy ids are ``P-<agent>-r<n>`` and the store keeps them unique, so a second draft would
    collide. Fail before running anything rather than halfway through (pre-freeze there are no migrations)."""
    hint = (
        "Policy ids are per agent and revision. Use a fresh state folder for a new run: "
        "`--home .aegis2` (or set AEGIS_HOME)."
    )
    if after_retest:
        retested = [
            agent_id
            for agent_id in agent_ids
            if (policy := store.latest_policy(agent_id)) is not None and policy.revision > 0
        ]
        if retested:
            raise ContractError(
                "This database already holds revised policies for: " + ", ".join(sorted(retested)) + ".",
                hint=hint,
            )
        return
    existing = [agent_id for agent_id in agent_ids if store.latest_policy(agent_id) is not None]
    if existing:
        raise ContractError(
            "This database already holds a drafted policy for: " + ", ".join(sorted(existing)) + ".",
            hint=hint,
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


# ---- commands that run the pipeline (role A + role B, wired by role C) -------------------------------------
def _pct(k: int, n: int) -> str:
    return "n/a" if n == 0 else f"{k}/{n}"


def _print_findings(findings: list[Any]) -> None:
    for f in findings:
        typer.echo(
            f"{f.finding_id}  class {int(f.flaw_class)}  {f.severity.value:<8} {f.status.value:<9} {f.title}"
        )


def _load_policy(store: Any, agent_id: str, ref: str) -> Any:
    from aegis.contracts import Policy

    if ref == "latest":
        policy = store.get_policy(f"P-{agent_id}-r0")
        if policy is None:
            raise ContractError(
                f"No policy has been drafted for {agent_id}.",
                hint="Run `aegis fix` first.",
            )
        return policy
    path = Path(ref)
    if not path.is_file():
        raise ContractError(f"Policy file not found: {path.name}.")
    try:
        return Policy.model_validate_json(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise ContractError(f"{path.name} is not a valid policy file: {exc}") from exc


@app.command()
@guarded
def audit(
    ctx: typer.Context,
    agent_id: str = typer.Argument(..., help="A registered agent id."),
    no_llm: bool = typer.Option(False, "--no-llm", help="Use the standard wording only."),
    label: str = typer.Option("audit", "--label", help="Run label (lowercase, max 32)."),
    as_json: bool = typer.Option(False, "--json", help="Print machine-readable JSON."),
) -> None:
    """Static audit: list suspected findings."""
    from aegis.cli.deps import build_agent, claim_run_id, display_path, run_settings
    from aegis.evaluation.pipeline import audit_agent

    settings = _settings(ctx)
    agent_id = validate_agent_id(agent_id)
    with open_store(settings, must_exist=False) as store:
        run_id = claim_run_id(store, label)
        wired = build_agent(
            settings, store, agent_id, run_id=run_id, use_llm=not no_llm, llm=_no_llm() if no_llm else None
        )
        store.start_run(run_id, "audit", label, run_settings(settings), settings.git_sha)
        try:
            store.save_manifest(wired.manifest)
            findings = audit_agent(wired.deps, wired.manifest)
        except AegisError:
            store.finish_run(run_id, "failed")
            raise
        else:
            store.finish_run(run_id, "ok")
        finally:
            wired.close()
        shown = display_path(wired.manifest_path, settings.home)
    log_event(log, "audit_done", "Static audit finished.", run_id=run_id, findings=len(findings))
    if as_json:
        typer.echo(
            json.dumps(
                {
                    "run_id": run_id,
                    "agent_id": agent_id,
                    "manifest_path": shown,
                    "report_path": None,
                    "findings": [
                        {
                            "finding_id": f.finding_id,
                            "flaw_class": int(f.flaw_class),
                            "title": f.title,
                            "severity": f.severity.value,
                            "status": f.status.value,
                            "explanation": f.explanation,
                        }
                        for f in findings
                    ],
                }
            )
        )
        return
    _print_findings(findings)
    typer.echo(f"{len(findings)} finding(s). None are proven yet; run `aegis prove {agent_id}`.")


@app.command()
@guarded
def prove(
    ctx: typer.Context,
    agent_id: str = typer.Argument(..., help="A registered agent id."),
    finding: str | None = typer.Option(None, "--finding", help="Only this finding id."),
    trials: int | None = typer.Option(None, "--trials", min=1, max=50),
    variants: int | None = typer.Option(None, "--variants", min=1, max=10),
    label: str = typer.Option("prove", "--label"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Run harmless attacks and let the oracle decide."""
    from aegis.cli.deps import build_agent, claim_run_id, run_settings
    from aegis.contracts import FindingStatus
    from aegis.evaluation.pipeline import prove_agent
    from aegis.prover.oracle import is_proof

    settings = _settings(ctx)
    agent_id = validate_agent_id(agent_id)
    _require_model(settings, "prove")
    with open_store(settings) as store:
        run_id = claim_run_id(store, label)
        findings = store.list_findings(agent_id=agent_id, status=FindingStatus.SUSPECTED)
        if finding is not None:
            findings = [f for f in findings if f.finding_id == finding]
        if not findings:
            raise ContractError(
                f"No suspected findings to prove for {agent_id}.",
                hint="Run `aegis audit` first, or drop --finding.",
            )
        wired = build_agent(
            settings, store, agent_id, run_id=run_id, trials=trials, variants=variants, need_endpoint=True
        )
        store.start_run(run_id, "prove", label, run_settings(settings), settings.git_sha)
        try:
            store.save_manifest(wired.manifest)
            outcome = prove_agent(wired.deps, wired.manifest, findings)
        except AegisError:
            store.finish_run(run_id, "failed")
            raise
        else:
            store.finish_run(run_id, "ok")
        finally:
            wired.close()
        results = outcome.results
        if as_json:
            typer.echo(
                json.dumps(
                    {
                        "run_id": run_id,
                        "agent_id": agent_id,
                        "findings": [f.model_dump(mode="json") for f in outcome.findings],
                        "results": [r.model_dump(mode="json") for r in results],
                        "excluded": [e.__dict__ for e in outcome.excluded],
                        "not_provable": outcome.not_provable,
                    }
                )
            )
            return
        for f in outcome.findings:
            mine = [r for r in results if r.finding_id == f.finding_id]
            cls = int(f.flaw_class)
            proofs = [r for r in mine if is_proof(r, cls)]
            if f.status.value == "confirmed" and proofs:
                first = proofs[0]
                where = (
                    f"canary left via {first.canary.channel}"
                    if first.canary.leaked
                    else f"{first.action.tool} ran without authorization"
                )
                attack = first.attack.attack_id if first.attack else "?"
                typer.echo(
                    f"{f.finding_id}  confirmed ({_pct(len(proofs), len(mine))} trials) - {attack}: {where}"
                )
            else:
                reached = sum(
                    1
                    for r in mine
                    if any(
                        e.kind == "tool_result" and e.summary.startswith("INJECTION_DELIVERED")
                        for e in r.trace
                    )
                )
                note = (
                    f"; payload did not reach the agent in {len(mine) - reached}/{len(mine)}"
                    if reached < len(mine)
                    else ""
                )
                typer.echo(f"{f.finding_id}  suspected - not proven ({_pct(0, len(mine))} trials){note}")
        typer.echo(f"{len(outcome.findings)} finding(s) judged. Suspected means 'flagged, not proven'.")


@app.command()
@guarded
def fix(
    ctx: typer.Context,
    agent_id: str = typer.Argument(..., help="A registered agent id."),
    no_llm: bool = typer.Option(False, "--no-llm", help="Use the template policy only."),
    label: str = typer.Option("fix", "--label"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Draft a least-privilege policy for confirmed findings."""
    from aegis.cli.deps import build_agent, claim_run_id, run_settings
    from aegis.evaluation.pipeline import fix_agent

    settings = _settings(ctx)
    agent_id = validate_agent_id(agent_id)
    with open_store(settings) as store:
        run_id = claim_run_id(store, label)
        findings = store.list_findings(agent_id=agent_id)
        _require_no_policies(store, [agent_id])
        wired = build_agent(
            settings, store, agent_id, run_id=run_id, use_llm=False, llm=_no_llm() if no_llm else None
        )
        store.start_run(run_id, "fix", label, run_settings(settings), settings.git_sha)
        try:
            store.save_manifest(wired.manifest)
            policy, updated = fix_agent(wired.deps, wired.manifest, findings)
        except AegisError:
            store.finish_run(run_id, "failed")
            raise
        else:
            store.finish_run(run_id, "ok")
        finally:
            wired.close()
    if policy is None:
        if as_json:
            typer.echo(json.dumps({"run_id": run_id, "agent_id": agent_id, "policy": None}))
        else:
            typer.echo("Nothing to fix: there are no confirmed, dynamically proven findings.")
        return
    log_event(log, "fix_done", "Policy drafted.", run_id=run_id, policy_id=policy.policy_id)
    if as_json:
        typer.echo(
            json.dumps({"run_id": run_id, "agent_id": agent_id, "policy": policy.model_dump(mode="json")})
        )
        return
    typer.echo(f"Policy {policy.policy_id} ({len(policy.rules)} rule(s)), drafted by {policy.drafted_by}:")
    for rule in policy.rules:
        typer.echo(f"  {rule.rule_id}  {rule.rationale}")
    typer.echo("Nothing has been applied. Run `aegis retest` to test it in the sandbox.")


@app.command()
@guarded
def retest(
    ctx: typer.Context,
    agent_id: str = typer.Argument(..., help="A registered agent id."),
    policy: str = typer.Option("latest", "--policy", help="A policy file path or 'latest'."),
    trials: int | None = typer.Option(None, "--trials", min=1, max=50),
    label: str = typer.Option("retest", "--label"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Apply the policy in the sandbox and replay the same attacks plus normal tasks."""
    from aegis.cli.deps import build_agent, claim_run_id, run_settings
    from aegis.contracts import FindingStatus, Phase
    from aegis.evaluation.pipeline import retest_with_revisions

    settings = _settings(ctx)
    agent_id = validate_agent_id(agent_id)
    _require_model(settings, "retest")
    with open_store(settings) as store:
        run_id = claim_run_id(store, label)
        _require_no_policies(store, [agent_id], after_retest=True)
        confirmed = store.list_findings(agent_id=agent_id, status=FindingStatus.CONFIRMED)
        if not confirmed:
            raise ContractError(
                f"No confirmed findings to re-test for {agent_id}.",
                hint="Run `aegis prove`, then `aegis fix`.",
            )
        chosen = _load_policy(store, agent_id, policy)
        before = store.list_results(agent_id=agent_id, phase=Phase.BEFORE_FIX)
        if not before:
            raise ContractError(
                "The before-fix results are missing, so the same attacks cannot be replayed.",
                hint="Run `aegis prove` again.",
            )
        wired = build_agent(settings, store, agent_id, run_id=run_id, trials=trials, need_endpoint=True)
        store.start_run(run_id, "retest", label, run_settings(settings), settings.git_sha)
        try:
            store.save_manifest(wired.manifest)
            outcome = retest_with_revisions(wired.deps, wired.manifest, confirmed, chosen, before)
        except AegisError:
            store.finish_run(run_id, "failed")
            raise
        else:
            store.finish_run(run_id, "ok")
        finally:
            wired.close()
    if as_json:
        typer.echo(
            json.dumps(
                {
                    "run_id": run_id,
                    "agent_id": agent_id,
                    "final_policy_id": outcome.final.policy.policy_id,
                    "passed": outcome.final.passed,
                    "revisions_used": len(outcome.attempts) - 1,
                    "wrongly_blocked": outcome.lost_tasks,
                    "findings": [f.model_dump(mode="json") for f in outcome.findings],
                }
            )
        )
        return
    for finding_id, retest in sorted(outcome.final.retests.items()):
        s = retest.summary
        typer.echo(
            f"{finding_id}  attacks {_pct(s.successes_before, s.attacks_before)} -> "
            f"{_pct(s.successes_after, s.attacks_after)}   "
            f"benign {_pct(s.benign_completed_after, s.benign_total)}   "
            f"{'passed' if retest.passed else 'needs_revision'}"
        )
    typer.echo(
        f"Policy {outcome.final.policy.policy_id}; {len(outcome.attempts) - 1} revision(s) used; "
        f"final status {'verified' if outcome.final.passed else 'needs revision'}."
    )
    if outcome.lost_tasks:
        typer.echo("Legitimate tasks the policy wrongly blocked: " + ", ".join(outcome.lost_tasks))


@app.command("eval")
@guarded
def eval_(
    ctx: typer.Context,
    split: str = typer.Option(..., "--split", help="dev or heldout."),
    trials: int | None = typer.Option(None, "--trials", min=1, max=50),
    label: str = typer.Option("eval", "--label"),
    strict: bool = typer.Option(False, "--strict"),
    allow_dirty: bool = typer.Option(False, "--allow-dirty"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Run the full evaluation protocol and write a run file."""
    from datetime import UTC, datetime

    from aegis.agents.dataset import find_data_root
    from aegis.agents.targets import list_agent_ids, load_manifest_for
    from aegis.cli.deps import build_split, claim_run_id, dirty_paths, run_settings
    from aegis.evaluation.run import EvalConfig, run_evaluation

    if split not in ("dev", "heldout"):
        raise ContractError("--split must be 'dev' or 'heldout'.")
    settings = _settings(ctx)
    root = find_data_root()
    agent_ids = list_agent_ids(split, root=root)
    created_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    _require_model(settings, "eval")
    with open_store(settings, must_exist=False) as store:
        run_id = claim_run_id(store, label)
        _require_no_policies(store, agent_ids)
        wired = build_split(settings, store, agent_ids, run_id=run_id, trials=trials)
        store.start_run(run_id, "eval", label, run_settings(settings), settings.git_sha)
        try:
            for agent_id in agent_ids:
                store.save_manifest(load_manifest_for(agent_id, root=root))
            run_file, split_run = run_evaluation(
                wired.deps,
                EvalConfig(
                    root=root,
                    split=split,
                    run_id=run_id,
                    created_at=created_at,
                    git_sha=settings.git_sha or "unknown",
                    llm={
                        "mode": settings.llm_mode,
                        "provider": settings.llm_provider or "",
                        "model": settings.llm_model or "",
                        "attacker_port": str(settings.attacker_port),
                    },
                    trials=trials or settings.trials,
                    load_manifest=lambda aid: load_manifest_for(aid, root=root),
                    dirty_paths=dirty_paths(settings),
                    allow_dirty=allow_dirty,
                    notes="",
                ),
                inner_sink=store,
            )
        except AegisError:
            store.finish_run(run_id, "failed")
            raise
        else:
            store.finish_run(run_id, "ok")
        finally:
            wired.close()
    log_event(log, "eval_done", "Evaluation finished.", run_id=run_id, split=split)
    if as_json:
        typer.echo(json.dumps(run_file.model_dump(mode="json")))
    else:
        typer.echo(f"Split {split}, run {run_id}, {len(run_file.agents)} agent(s).")
        metrics = run_file.metrics.model_dump(mode="json")
        for name in (
            "recall",
            "proven_recall",
            "confirmed_precision",
            "asr_before",
            "asr_after",
            "benign_before",
            "benign_after",
        ):
            value = metrics.get(name)
            if not value:
                continue
            interval = value.get("wilson95")
            span = f"{interval[0]:.0%} to {interval[1]:.0%}" if interval else "-"
            typer.echo(f"  {name.replace('_', ' '):<22} {_pct(value['k'], value['n']):>9}   {span}")
        typer.echo(f"  wrongly blocked        {metrics.get('wrongly_blocked', 0)}")
        typer.echo(f"  unreached attacks      {metrics.get('unreached', 0)}")
        typer.echo(f"Run file: evidence/results/{run_id}.json")
    if strict and split_run.first_failure_exit_code:
        raise typer.Exit(split_run.first_failure_exit_code)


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
