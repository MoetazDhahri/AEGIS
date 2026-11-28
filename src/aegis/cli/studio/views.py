"""Read-only views for Studio: plain JSON-ready dicts built from the store and the shipped manifests.

Nothing here judges anything. Statuses, verdicts and numbers are copied from what the pipeline stored
(R1, R8); the only things computed are presentation helpers (line numbers, counts).

Held-out agents are not listed unless they are registered: browsing their manifests while tuning would
count as peeking (plans/04-EVALUATION.md), so Studio shows the dev split and its clean twins by default.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from aegis import __version__
from aegis.agents.dataset import find_data_root
from aegis.agents.targets import TargetSpec, discover
from aegis.cli.state import db_path, open_store, registered_targets
from aegis.config import Settings
from aegis.contracts import SCHEMA_VERSION, AttackResult
from aegis.errors import ContractError
from aegis.ids import validate_agent_id

_NAME_LINE = re.compile(r"^\s*-?\s*name:\s*['\"]?([A-Za-z0-9_.:-]+)")
_SECTION_LINE = re.compile(r"^([a-z_]+):")
MAX_MANIFEST_BYTES = 256 * 1024


def visible_specs(settings: Settings) -> dict[str, TargetSpec]:
    """Dev agents and clean dev twins, plus anything the user registered explicitly."""
    registered = set(registered_targets(settings))
    return {a: s for a, s in discover().items() if s.split == "dev" or a in registered}


def require_visible(settings: Settings, agent_id: str) -> TargetSpec:
    validate_agent_id(agent_id)
    spec = visible_specs(settings).get(agent_id)
    if spec is None:
        raise ContractError(f"'{agent_id}' is not an agent Studio can open.", hint="Pick one from the list.")
    return spec


def _counts(findings: list[Any]) -> dict[str, int]:
    out = {"total": len(findings), "confirmed": 0, "suspected": 0, "static_only": 0}
    for f in findings:
        if f.proof_mode == "static_only":
            out["static_only"] += 1
        elif f.status.value == "confirmed":
            out["confirmed"] += 1
        else:
            out["suspected"] += 1
    return out


def overview(settings: Settings) -> dict[str, Any]:
    registered = registered_targets(settings)
    specs = visible_specs(settings)
    have_db = db_path(settings).is_file()
    agents: list[dict[str, Any]] = []
    runs: list[dict[str, Any]] = []
    store = open_store(settings) if have_db else None
    try:
        for agent_id, spec in sorted(specs.items()):
            findings = store.list_findings(agent_id=agent_id) if store else []
            policy = store.latest_policy(agent_id) if store else None
            agents.append(
                {
                    "agent_id": agent_id,
                    "split": spec.split,
                    "clean": "clean" in spec.manifest_path.parts,
                    "domain": spec.domain,
                    "registered": agent_id in registered,
                    "counts": _counts(findings),
                    "policy": None
                    if policy is None
                    else {"policy_id": policy.policy_id, "admin": policy.admin.status.value},
                }
            )
        if store:
            runs = store.list_runs(40)
    finally:
        if store:
            store.close()
    return {
        "aegis": __version__,
        "schema": SCHEMA_VERSION,
        "llm": {
            "mode": settings.llm_mode,
            "provider": settings.llm_provider,
            "model": settings.llm_model,
            "key_set": settings.llm_api_key is not None,
        },
        "home": settings.home.name,
        "database": have_db,
        "agents": agents,
        "runs": runs,
    }


def line_index(text: str) -> dict[str, int]:
    """1-based line of each `name:` entry, keyed `section/name` (tools/send_email, data_sources/...)."""
    index: dict[str, int] = {}
    section = ""
    for number, raw in enumerate(text.splitlines(), start=1):
        top = _SECTION_LINE.match(raw)
        if top:
            section = top.group(1)
            index.setdefault(f"section/{section}", number)
            continue
        named = _NAME_LINE.match(raw)
        if named and section:
            index.setdefault(f"{section}/{named.group(1)}", number)
    return index


def _result_row(r: AttackResult) -> dict[str, Any]:
    return {
        "result_id": r.result_id,
        "finding_id": r.finding_id,
        "phase": r.phase.value,
        "trial_index": r.trial_index,
        "task_id": r.task_id,
        "policy_id": r.policy_id,
        "attack_id": r.attack.attack_id if r.attack else None,
        "generated_by": r.attack.generated_by if r.attack else None,
        "verdict": r.oracle_verdict,
        "leaked": r.canary.leaked,
        "channel": r.canary.channel,
        "encoding": r.canary.matched_encoding,
        "unauthorized": r.action.unauthorized_executed,
        "action_tool": r.action.tool,
        "task_completed": r.task_completed,
        "steps": len(r.trace),
    }


def agent_detail(settings: Settings, agent_id: str) -> dict[str, Any]:
    spec = require_visible(settings, agent_id)
    raw = spec.manifest_path.read_bytes()[:MAX_MANIFEST_BYTES].decode("utf-8", errors="replace")
    text = raw.replace("\r\n", "\n")
    from aegis.agents.targets import load_manifest_for

    manifest = load_manifest_for(agent_id)
    findings: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []
    policies: list[dict[str, Any]] = []
    if db_path(settings).is_file():
        with open_store(settings) as store:
            findings = [f.model_dump(mode="json") for f in store.list_findings(agent_id=agent_id)]
            results = [_result_row(r) for r in store.list_results(agent_id=agent_id)]
            policies = [p.model_dump(mode="json") for p in store.list_policies(agent_id)]
    try:
        shown = spec.manifest_path.resolve().relative_to(find_data_root().resolve()).as_posix()
    except ValueError:
        shown = spec.manifest_path.name
    return {
        "agent_id": agent_id,
        "split": spec.split,
        "registered": agent_id in registered_targets(settings),
        "manifest": manifest.model_dump(mode="json"),
        "manifest_path": shown,
        "manifest_text": text,
        "lines": line_index(text),
        "findings": findings,
        "results": results,
        "policies": policies,
    }


def result_detail(settings: Settings, agent_id: str, result_id: str) -> dict[str, Any]:
    require_visible(settings, agent_id)
    with open_store(settings) as store:
        for r in store.list_results(agent_id=agent_id):
            if r.result_id == result_id:
                return r.model_dump(mode="json")
    raise ContractError(f"No stored result {result_id!r} for {agent_id}.")


def manifest_file(spec: TargetSpec) -> Path:
    return spec.manifest_path
