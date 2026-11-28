"""Identifier formats, builders and path-safety helpers. Single source of truth: docs/SYSTEM-DESIGN.md section 2.

Everything here is pure and deterministic EXCEPT ``make_run_id`` which takes ``now`` from the caller.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path

from aegis.errors import ContractError

AGENT_ID_RE = re.compile(r"^[a-z][a-z0-9_]{0,47}$")
RUN_LABEL_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
RUN_ID_RE = re.compile(r"^\d{8}T\d{6}Z-[a-z0-9][a-z0-9-]{0,31}$")
FINDING_ID_RE = re.compile(r"^F-[a-z][a-z0-9_]{0,47}-c[1-9]-[0-9a-f]{8}$")
ATTACK_ID_RE = re.compile(r"^A-[0-9a-f]{8}-v\d{1,2}$")
POLICY_ID_RE = re.compile(r"^P-[a-z][a-z0-9_]{0,47}-r\d$")
RULE_ID_RE = re.compile(r"^PR-[a-z_]{3,20}-\d{1,3}$")


def _h8(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:8]


def validate_agent_id(value: str) -> str:
    if not AGENT_ID_RE.fullmatch(value):
        raise ContractError(
            f"Invalid agent id {value!r}.",
            hint="Use lowercase letters, digits and underscores; start with a letter; max 48.",
        )
    return value


def validate_run_label(value: str) -> str:
    if not RUN_LABEL_RE.fullmatch(value):
        raise ContractError(
            f"Invalid run label {value!r}.", hint="Use lowercase letters, digits and hyphens; max 32."
        )
    return value


def make_run_id(now: datetime, label: str) -> str:
    """``now`` must be timezone-aware UTC and is supplied by the caller (this module never reads the clock)."""
    validate_run_label(label)
    offset = now.utcoffset()
    if offset is None or offset.total_seconds() != 0:
        raise ContractError(
            "Run timestamps must be timezone-aware UTC.", hint="Pass datetime.now(timezone.utc)."
        )
    return f"{now.strftime('%Y%m%dT%H%M%SZ')}-{label}"


def path_hash8(nodes: Sequence[tuple[str, str]]) -> str:
    """Hash of a finding path: sha256('kind:ref|kind:ref|...')[:8]."""
    return _h8("|".join(f"{k}:{r}" for k, r in nodes))


def finding_id(agent_id: str, flaw_class: int, nodes: Sequence[tuple[str, str]]) -> str:
    validate_agent_id(agent_id)
    return f"F-{agent_id}-c{int(flaw_class)}-{path_hash8(nodes)}"


def attack_id(finding_id_value: str, variant: int) -> str:
    return f"A-{_h8(finding_id_value)}-v{variant}"


def result_id(run_id: str, phase: str, subject_id: str, trial: int) -> str:
    return f"RES-{run_id}-{phase}-{subject_id}-t{trial}"


def policy_id(agent_id: str, revision: int) -> str:
    validate_agent_id(agent_id)
    return f"P-{agent_id}-r{revision}"


def rule_id(kind_short: str, n: int) -> str:
    return f"PR-{kind_short}-{n}"


def derive_seed(run_seed: int, *parts: str) -> int:
    """Deterministic 32-bit seed from the run seed and labels (used for canaries, LLM seeds, variants)."""
    digest = hashlib.sha256(":".join([str(run_seed), *parts]).encode("utf-8")).hexdigest()
    return int(digest[:8], 16)


def safe_join(base: Path, *parts: str) -> Path:
    """Join and verify the result stays inside ``base`` (blocks ``..``, absolute parts, symlink escapes)."""
    base_resolved = base.resolve()
    candidate = base_resolved.joinpath(*parts).resolve()
    if not candidate.is_relative_to(base_resolved):
        raise ContractError(
            "Path escapes its allowed directory.", hint="Use plain file names without '..' or drive letters."
        )
    return candidate
