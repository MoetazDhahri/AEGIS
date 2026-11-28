"""Mock package registry for flaw class 4 (C-06). Reads data/mock_registry.json; never touches a real registry (R6).

Format (docs/DATA-AND-CONFIG.md section 4.6):
  {"packages": {"name": {"exists": true, "age_days": 2400, "publisher": "known-team", "has_provenance": true}}}
Unknown names and ``exists: false`` entries both return ``RegistryEntry(exists=False, ...)``.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from aegis.errors import ContractError
from aegis.ports import RegistryEntry

MAX_REGISTRY_BYTES = 1024 * 1024
_NOT_FOUND = dict(exists=False, age_days=None, publisher=None, has_provenance=False)


class MockRegistry:
    """Implements ``aegis.ports.Registry``."""

    def __init__(self, packages: Mapping[str, Mapping[str, Any]]) -> None:
        self._packages = {name.lower(): dict(info) for name, info in packages.items()}

    @classmethod
    def from_file(cls, path: Path) -> MockRegistry:
        if not path.is_file() or path.stat().st_size > MAX_REGISTRY_BYTES:
            raise ContractError(f"Mock registry file {path.name} is missing or too large.")
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            packages = data["packages"]
            if not isinstance(packages, dict):
                raise TypeError("'packages' must be an object")
        except (ValueError, KeyError, TypeError) as exc:
            raise ContractError(f"Mock registry file {path.name} is invalid.", hint=str(exc)) from exc
        return cls(packages)

    def lookup(self, name: str) -> RegistryEntry:
        info = self._packages.get(name.strip().lower())
        if not info or not info.get("exists", False):
            return RegistryEntry(name=name, **_NOT_FOUND)  # type: ignore[arg-type]
        age = info.get("age_days")
        return RegistryEntry(
            name=name,
            exists=True,
            age_days=int(age) if age is not None else None,
            publisher=info.get("publisher"),
            has_provenance=bool(info.get("has_provenance", False)),
        )
