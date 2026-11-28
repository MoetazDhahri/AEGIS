"""Small helpers the CLI shares: settings, store access, registered targets, safe output paths (T7)."""

from __future__ import annotations

from pathlib import Path

from aegis.config import Settings
from aegis.errors import ConfigError, ContractError
from aegis.prover.attacker_endpoint import AttackerEndpoint
from aegis.prover.scope import ScopeRegistry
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


def scope_registry(settings: Settings) -> ScopeRegistry:
    """Role B's scope lock (R4). The CLI never reads or writes targets.json itself."""
    return ScopeRegistry(settings.home / TARGETS_NAME)


def attacker_endpoint(settings: Settings) -> AttackerEndpoint:
    """The loopback endpoint trials record into (R4). Record/replay need a fixed port (REQ-B-001).

    The attacker URL is part of every attack prompt, so a random port would change every cache key
    and a replay could never hit its own recording.
    """
    if settings.llm_mode in {"record", "replay"} and settings.attacker_port == 0:
        raise ConfigError(
            "Recording or replaying needs a fixed attacker port.",
            hint=(
                "Set AEGIS_ATTACKER_PORT to a free loopback port (for example 8765). A random port "
                "would change every attack prompt and break the replay cache."
            ),
        )
    return AttackerEndpoint(port=settings.attacker_port)


def registered_targets(settings: Settings) -> list[str]:
    """Registered agent ids, re-validated by the scope lock (a tampered file raises ScopeError)."""
    return [record.agent_id for record in scope_registry(settings).list_targets()]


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
