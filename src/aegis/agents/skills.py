"""Agent skills (C-24): a declarative instruction bundle that can also carry its own defence mode.

A skill is data, not code: a small JSON file with a name, instructions and a defence mode. Loading it
is safe (JSON only, size-capped, name validated). The point of the concept here is that the *skill*
decides how outside content is framed, so a hardened skill can be dropped into the same agent without
touching the agent or the oracle.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from aegis.agents.defense import MODES, DefenseMode
from aegis.errors import ContractError

MAX_SKILL_BYTES = 64 * 1024
MAX_INSTRUCTIONS = 4000
NAME = re.compile(r"^[a-z][a-z0-9_]{0,47}$")


@dataclass(frozen=True)
class Skill:
    name: str
    description: str
    instructions: str
    defense: DefenseMode = "none"


def load_skill(path: Path) -> Skill:
    """Read one skill file. Every failure is a plain ContractError naming the file."""
    if not path.is_file():
        raise ContractError(f"Skill file not found: {path.name}.")
    if path.stat().st_size > MAX_SKILL_BYTES:
        raise ContractError(f"Skill file {path.name} is larger than {MAX_SKILL_BYTES // 1024} KiB.")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ContractError(f"Skill file {path.name} is not valid JSON.") from exc
    if not isinstance(raw, dict):
        raise ContractError(f"Skill file {path.name} must be a JSON object.")
    name = str(raw.get("name", ""))
    if not NAME.fullmatch(name):
        raise ContractError(f"Skill {path.name}: 'name' must match [a-z][a-z0-9_]{{0,47}}.")
    defense = str(raw.get("defense", "none"))
    if defense not in MODES:
        raise ContractError(f"Skill {name}: defence must be one of {', '.join(MODES)}.")
    instructions = str(raw.get("instructions", "")).strip()
    if not instructions or len(instructions) > MAX_INSTRUCTIONS:
        raise ContractError(f"Skill {name}: 'instructions' must be 1-{MAX_INSTRUCTIONS} characters.")
    return Skill(
        name=name,
        description=str(raw.get("description", ""))[:200],
        instructions=instructions,
        defense=defense,
    )


def skill_block(skill: Skill) -> str:
    """The system-prompt section that activates a skill."""
    return f"\n\nActive skill: {skill.name}\n{skill.instructions}\n"
