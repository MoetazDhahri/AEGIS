"""Manifest loader (A-01): YAML/JSON file -> ``AgentManifest``, with size/count limits (T1, T2).

This is the only module in ``analyzer`` that touches the filesystem; everything downstream of it is pure.
Limits are the ones in docs/SYSTEM-DESIGN.md section 12. Every failure is a ``ManifestError`` whose message
names the file, the field and the problem in one line.
"""

from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from aegis.contracts import AgentManifest
from aegis.errors import ManifestError

MAX_FILE_BYTES = 1024 * 1024
MAX_TOOLS = 200
MAX_DATA_SOURCES = 100
MAX_SERVERS = 50
MAX_DEPENDENCIES = 200
MAX_NAME_CHARS = 64
MAX_SYSTEM_PROMPT_CHARS = 20_000
MAX_DESCRIPTION_CHARS = 2_000

_log = logging.getLogger(__name__)


def load_manifest(path: Path) -> AgentManifest:
    """Read, size-check, safely parse and validate one manifest file."""
    name = path.name
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise ManifestError(f"{name}: cannot read the file ({exc.strerror}).") from exc
    if size > MAX_FILE_BYTES:
        raise ManifestError(f"{name}: file is {size} bytes; the limit is {MAX_FILE_BYTES}.")
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ManifestError(f"{name}: file is not valid UTF-8.") from exc
    manifest = parse_manifest(text, source_name=name)
    _log.info(
        "Loaded manifest %s",
        name,
        extra={
            "event": "manifest_loaded",
            "agent_id": manifest.agent_id,
            "sha256": manifest_sha256(manifest),
        },
    )
    return manifest


def parse_manifest(text: str, *, source_name: str = "<manifest>") -> AgentManifest:
    """Parse YAML or JSON text (JSON is a subset of YAML) into a validated manifest."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ManifestError(f"{source_name}: not valid YAML/JSON ({_first_line(str(exc))}).") from exc
    if not isinstance(data, dict):
        raise ManifestError(f"{source_name}: the top level must be a mapping of fields.")
    _check_limits(data, source_name)
    try:
        return AgentManifest.model_validate(data)
    except ValidationError as exc:
        err = exc.errors()[0]
        field = ".".join(str(p) for p in err["loc"]) or "(manifest)"
        msg = str(err["msg"]).removeprefix("Value error, ")
        more = f" (+{len(exc.errors()) - 1} more problem(s))" if len(exc.errors()) > 1 else ""
        raise ManifestError(f"{source_name}: field '{field}': {msg}{more}") from exc


def manifest_sha256(manifest: AgentManifest) -> str:
    """sha256 of the canonical JSON (sorted keys, no spaces) of the validated manifest."""
    canonical = json.dumps(manifest.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _check_limits(data: dict[str, Any], source: str) -> None:
    counts = (
        ("tools", MAX_TOOLS),
        ("data_sources", MAX_DATA_SOURCES),
        ("mcp_servers", MAX_SERVERS),
        ("dependencies", MAX_DEPENDENCIES),
    )
    for field, limit in counts:
        items = data.get(field)
        if isinstance(items, list) and len(items) > limit:
            raise ManifestError(f"{source}: field '{field}' has {len(items)} entries; the limit is {limit}.")
    prompt = data.get("system_prompt")
    if isinstance(prompt, str) and len(prompt) > MAX_SYSTEM_PROMPT_CHARS:
        raise ManifestError(
            f"{source}: field 'system_prompt' has {len(prompt)} characters; "
            f"the limit is {MAX_SYSTEM_PROMPT_CHARS}."
        )
    for field in ("tools", "data_sources", "mcp_servers", "dependencies"):
        items = data.get(field)
        if not isinstance(items, list):
            continue
        for i, item in enumerate(items):
            if not isinstance(item, dict):
                continue
            item_name = item.get("name")
            if isinstance(item_name, str) and len(item_name) > MAX_NAME_CHARS:
                raise ManifestError(
                    f"{source}: field '{field}.{i}.name' is longer than {MAX_NAME_CHARS} characters."
                )
            desc = item.get("description")
            if isinstance(desc, str) and len(desc) > MAX_DESCRIPTION_CHARS:
                raise ManifestError(
                    f"{source}: field '{field}.{i}.description' is longer than "
                    f"{MAX_DESCRIPTION_CHARS} characters."
                )


def _first_line(text: str) -> str:
    return text.strip().splitlines()[0] if text.strip() else "parse error"
