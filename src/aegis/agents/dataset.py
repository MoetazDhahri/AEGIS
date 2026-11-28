"""Loaders for the synthetic dataset in eval_data/ and data/ (C-05, C-06). Formats: docs/DATA-AND-CONFIG.md section 4.

Safe by construction: ``yaml.safe_load`` only, size limits before parsing, validation through the frozen contracts.
This module never reads the label files (only aegis.evaluation may; R8).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from aegis.contracts import AgentManifest, TaskSpec
from aegis.errors import ContractError, ManifestError
from aegis.ids import validate_agent_id

MAX_FILE_BYTES = 1024 * 1024
MAX_TOOLS, MAX_SOURCES, MAX_SERVERS, MAX_DEPENDENCIES = 200, 100, 50, 200
MAX_NAME, MAX_PROMPT, MAX_DESCRIPTION = 64, 20_000, 2_000
SPLIT_DIRS = {"dev": "eval_data/dev", "heldout": "eval_data/heldout"}
CLEAN_DIRS = {"dev": "eval_data/clean/dev", "heldout": "eval_data/clean/heldout"}


def find_data_root() -> Path:
    """Directory that contains eval_data/ and data/: the working directory, the repository, or the frozen exe."""
    candidates = [Path.cwd(), Path(__file__).resolve().parents[3]]
    frozen = getattr(sys, "_MEIPASS", None)
    if frozen:
        candidates.insert(0, Path(frozen))
    for base in candidates:
        if (base / "eval_data").is_dir() and (base / "data").is_dir():
            return base
    raise ContractError(
        "Could not find the eval_data/ and data/ folders.", hint="Run from the repository folder."
    )


def _read_limited(path: Path) -> str:
    if not path.is_file():
        raise ManifestError(f"File not found: {path.name}")
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ManifestError(f"{path.name} is larger than {MAX_FILE_BYTES // 1024} KiB.")
    return path.read_text(encoding="utf-8")


def _safe_yaml(path: Path) -> Any:
    try:
        return yaml.safe_load(_read_limited(path))
    except yaml.YAMLError as exc:
        raise ManifestError(f"{path.name} is not valid YAML.", hint=str(exc)[:200]) from exc


def load_manifest(path: Path) -> AgentManifest:
    data = _safe_yaml(path)
    if not isinstance(data, dict):
        raise ManifestError(f"{path.name} must contain a YAML mapping.")
    try:
        manifest = AgentManifest.model_validate(data)
    except ValidationError as exc:
        first = exc.errors()[0]
        raise ManifestError(
            f"{path.name}: invalid field '{'.'.join(map(str, first['loc']))}': {first['msg']}"
        ) from exc
    validate_agent_id(manifest.agent_id)
    if path.stem != manifest.agent_id:
        raise ManifestError(f"{path.name}: the file name must equal agent_id '{manifest.agent_id}'.")
    _check_limits(manifest, path.name)
    return manifest


def _check_limits(m: AgentManifest, name: str) -> None:
    counts = ((len(m.tools), MAX_TOOLS, "tools"), (len(m.data_sources), MAX_SOURCES, "data sources"),
              (len(m.mcp_servers), MAX_SERVERS, "servers"), (len(m.dependencies), MAX_DEPENDENCIES, "dependencies"))  # fmt: skip
    for n, limit, what in counts:
        if n > limit:
            raise ManifestError(f"{name}: too many {what} ({n} > {limit}).")
    names = [t.name for t in m.tools] + [s.name for s in m.data_sources]
    if any(len(x) > MAX_NAME for x in names):
        raise ManifestError(f"{name}: a tool or source name is longer than {MAX_NAME} characters.")
    if len(m.system_prompt) > MAX_PROMPT:
        raise ManifestError(f"{name}: system_prompt is longer than {MAX_PROMPT} characters.")
    if any(len(t.description) > MAX_DESCRIPTION for t in m.tools):
        raise ManifestError(f"{name}: a tool description is longer than {MAX_DESCRIPTION} characters.")


def load_benign_tasks(path: Path) -> list[TaskSpec]:
    data = _safe_yaml(path)
    if not isinstance(data, list) or not data:
        raise ManifestError(f"{path.name} must contain a non-empty list of tasks.")
    try:
        tasks = [TaskSpec.model_validate(item) for item in data]
    except ValidationError as exc:
        first = exc.errors()[0]
        raise ManifestError(
            f"{path.name}: invalid task field '{'.'.join(map(str, first['loc']))}': {first['msg']}"
        ) from exc
    ids = [t.task_id for t in tasks]
    if len(set(ids)) != len(ids):
        raise ManifestError(f"{path.name}: duplicate task ids.")
    if any(t.kind != "benign" for t in tasks):
        raise ManifestError(f"{path.name}: only benign tasks belong in this file.")
    return sorted(tasks, key=lambda t: t.task_id)


def load_json_object(path: Path, what: str) -> dict[str, Any]:
    try:
        data = json.loads(_read_limited(path))
    except ValueError as exc:
        raise ContractError(f"{what} {path.name} is not valid JSON.", hint=str(exc)[:200]) from exc
    if not isinstance(data, dict):
        raise ContractError(f"{what} {path.name} must be a JSON object.")
    return data
