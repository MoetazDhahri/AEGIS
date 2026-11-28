"""Small helpers the CLI shares: settings, store access, registered targets, safe output paths (T7)."""

from __future__ import annotations

import json
from pathlib import Path

from aegis.config import Settings
from aegis.errors import ContractError
from aegis.ids import validate_agent_id
from aegis.store import Store

DB_NAME = "aegis.sqlite"
TARGETS_NAME = "targets.json"


def db_path(settings: Settings) -> Path:
    return settings.home / DB_NAME


def open_store(settings: Settings, *, must_exist: bool = True) -> Store:
    path = db_path(settings)
    if must_exist and not path.is_file():
        raise ContractError("There is no findings database yet.", hint="Run `aegis audit <agent_id>` first.")
    return Store(path)


def registered_targets(settings: Settings) -> list[str]:
    """Agent ids from .aegis/targets.json (format: docs/DATA-AND-CONFIG.md 4.5). Missing file means none."""
    path = settings.home / TARGETS_NAME
    if not path.is_file():
        return []
    try:
        targets = json.loads(path.read_text(encoding="utf-8"))["targets"]
        if not isinstance(targets, dict):
            raise TypeError("'targets' must be an object")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise ContractError(f"{TARGETS_NAME} is unreadable.", hint=str(exc)[:160]) from exc
    return sorted(validate_agent_id(str(agent_id)) for agent_id in targets)


def safe_output_path(settings: Settings, raw: Path) -> Path:
    """Output files may only be written under the current folder or AEGIS_HOME (never elsewhere)."""
    candidate = raw.resolve()
    for base in (Path.cwd().resolve(), settings.home.resolve()):
        if candidate.is_relative_to(base):
            return candidate
    raise ContractError(
        "Output files must stay inside the current folder or the AEGIS home folder.",
        hint="Choose a path below it.",
    )
