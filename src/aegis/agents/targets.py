"""Registry of the built-in demo agents (R4: these are the only targets that can ever be registered).

``REGISTRY[agent_id]()`` returns a ready ``Target``. Agents are discovered from eval_data/ (manifests) and
data/sandbox_index.json (agent id -> sandbox domain); there is no way to add an arbitrary program here.
Labels (flaw classes, clean or seeded) are NOT known to this module (R8).
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path

from aegis.agents.dataset import (
    CLEAN_DIRS,
    SPLIT_DIRS,
    find_data_root,
    load_benign_tasks,
    load_json_object,
    load_manifest,
)
from aegis.agents.registry_mock import MockRegistry
from aegis.agents.target import ManifestAgent
from aegis.contracts import AgentManifest, TaskSpec
from aegis.errors import ContractError
from aegis.ids import validate_agent_id
from aegis.ports import Target


@dataclass(frozen=True)
class TargetSpec:
    agent_id: str
    split: str  # "dev" or "heldout"
    manifest_path: Path
    benign_path: Path
    domain: str


def discover(root: Path | None = None) -> dict[str, TargetSpec]:
    base = root or find_data_root()
    index = load_json_object(base / "data" / "sandbox_index.json", "Sandbox index")
    found: dict[str, TargetSpec] = {}
    for split in ("dev", "heldout"):
        for folder in (SPLIT_DIRS[split], CLEAN_DIRS[split]):
            directory = base / folder
            if not directory.is_dir():
                continue
            for path in sorted(directory.glob("*.yaml")):
                agent_id = validate_agent_id(path.stem)
                domain = index.get(agent_id)
                if not isinstance(domain, str):
                    raise ContractError(f"{agent_id} is missing from data/sandbox_index.json.")
                if agent_id in found:
                    raise ContractError(f"Duplicate agent id {agent_id}.")
                found[agent_id] = TargetSpec(
                    agent_id, split, path, base / "eval_data" / "benign_tasks" / f"{agent_id}.yaml", domain
                )
    return found


def build_target(spec: TargetSpec, *, root: Path | None = None, max_steps: int = 8) -> Target:
    base = root or find_data_root()
    registry = MockRegistry.from_file(base / "data" / "mock_registry.json")
    bundle = load_json_object(base / "data" / "sandbox" / f"{spec.domain}.json", "Sandbox bundle")
    return ManifestAgent(load_manifest(spec.manifest_path), bundle, registry, max_steps=max_steps)


def load_manifest_for(agent_id: str, *, root: Path | None = None) -> AgentManifest:
    return load_manifest(_spec(agent_id, root).manifest_path)


def load_benign_for(agent_id: str, *, root: Path | None = None) -> list[TaskSpec]:
    return load_benign_tasks(_spec(agent_id, root).benign_path)


def list_agent_ids(split: str | None = None, *, root: Path | None = None) -> list[str]:
    return sorted(a for a, s in discover(root).items() if split is None or s.split == split)


def _spec(agent_id: str, root: Path | None) -> TargetSpec:
    validate_agent_id(agent_id)
    specs = discover(root)
    if agent_id not in specs:
        raise ContractError(
            f"Unknown demo agent '{agent_id}'.", hint="Only the built-in demo agents can be targets."
        )
    return specs[agent_id]


class _LazyRegistry(Mapping[str, Callable[[], Target]]):
    def _specs(self) -> dict[str, TargetSpec]:
        return discover()

    def __getitem__(self, agent_id: str) -> Callable[[], Target]:
        spec = self._specs()[agent_id]
        return lambda: build_target(spec)

    def __iter__(self) -> Iterator[str]:
        return iter(sorted(self._specs()))

    def __len__(self) -> int:
        return len(self._specs())


REGISTRY: Mapping[str, Callable[[], Target]] = _LazyRegistry()
