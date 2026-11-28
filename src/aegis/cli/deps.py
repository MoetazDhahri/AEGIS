"""Build the collaborators ``evaluation.pipeline`` needs (C-07). Construction only.

No detection, proof, judging or policy logic lives here. The CLI hands every decision to the role A or
role B module that owns it and only wires settings, the store and the built-in demo agents together.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from aegis import ids
from aegis.agents import dataset as agent_data
from aegis.agents.registry_mock import MockRegistry
from aegis.agents.sandbox import PLACEHOLDER
from aegis.agents.targets import (
    TargetSpec,
    build_target,
    discover,
    load_benign_for,
    load_manifest_for,
)
from aegis.analyzer import StaticAnalyzer
from aegis.cli.state import attacker_endpoint, scope_registry
from aegis.config import Settings
from aegis.contracts import AgentManifest
from aegis.enforcement import gateway_factory
from aegis.errors import ConfigError, ContractError, LLMUnavailableError
from aegis.evaluation.pipeline import Deps
from aegis.explain import make_explainer
from aegis.fixgen import Fixer
from aegis.llm import make_client
from aegis.ports import LLMClient, LLMResponse, LLMRole
from aegis.prover.attacker_endpoint import AttackerEndpoint
from aegis.prover.canary import CanaryRegistry
from aegis.prover.runner import TrialContext
from aegis.store import Store


class _NoLLM:
    """Template-only client. Every call reports the model as unavailable, so the designed
    fallbacks in ``explain`` and ``fixgen`` produce the standard wording instead of a model answer."""

    def complete(
        self,
        *,
        role: LLMRole,
        system: str,
        prompt: str,
        temperature: float = 0.0,
        seed: int | None = None,
    ) -> LLMResponse:
        raise LLMUnavailableError("The language model is disabled for this command.")


def no_llm_client() -> LLMClient:
    return _NoLLM()


def _default_client(settings: Settings) -> LLMClient:
    """Fake mode has no model to call: use the template-only client so the error is explicit."""
    return no_llm_client() if settings.llm_mode == "fake" else make_client(settings)


def _start(endpoint: AttackerEndpoint, settings: Settings) -> None:
    """Start the loopback endpoint, turning an occupied port into a plain configuration error."""
    try:
        endpoint.start()
    except OSError as exc:
        raise ConfigError(
            f"Could not start the attacker endpoint on port {settings.attacker_port}.",
            hint="Choose another AEGIS_ATTACKER_PORT, or leave it 0 to let the system pick a free port.",
        ) from exc


@dataclass
class Wired:
    """One command's collaborators, plus the endpoint it must stop."""

    deps: Deps
    manifest: AgentManifest
    manifest_path: Path
    run_id: str
    endpoint: AttackerEndpoint | None = None

    def close(self) -> None:
        if self.endpoint is not None:
            self.endpoint.stop()
            self.endpoint = None


def new_run_id(label: str, now: datetime | None = None) -> str:
    return ids.make_run_id(now or datetime.now(UTC), label)


def claim_run_id(store: Store, label: str, now: datetime | None = None) -> str:
    """A run id that is free in ``store``. Ids have one-second resolution, so two commands with the
    same label in the same second get ``-2``, ``-3``, ... instead of colliding."""
    stamp = now or datetime.now(UTC)
    base = ids.make_run_id(stamp, label)
    if not store.has_run(base):
        return base
    for n in range(2, 100):
        candidate = ids.make_run_id(stamp, f"{label}-{n}")
        if not store.has_run(candidate):
            return candidate
    raise ContractError("Too many runs with this label in the same second.", hint="Choose another --label.")


def run_settings(settings: Settings) -> str:
    """Settings recorded with a run. The API key is excluded, never written to the store (R12)."""
    return settings.model_dump_json(exclude={"llm_api_key", "dirty_paths"})


def dirty_paths(settings: Settings) -> list[str]:
    return [part.strip() for part in settings.dirty_paths.split(",") if part.strip()]


def canary_label(spec: TargetSpec, root: Path) -> str | None:
    """The canary label the agent's sandbox actually plants (labels differ per domain bundle)."""
    bundle = agent_data.load_json_object(root / "data" / "sandbox" / f"{spec.domain}.json", "Sandbox bundle")
    labels = sorted(set(PLACEHOLDER.findall(json.dumps(bundle))))
    return labels[0] if labels else None


def _require(specs: dict[str, TargetSpec], agent_id: str) -> TargetSpec:
    spec = specs.get(agent_id)
    if spec is None:
        raise ContractError(
            f"Unknown demo agent '{agent_id}'.", hint="Only the built-in demo agents can be targets."
        )
    return spec


def build_agent(
    settings: Settings,
    store: Store,
    agent_id: str,
    *,
    run_id: str,
    trials: int | None = None,
    variants: int | None = None,
    use_llm: bool = True,
    need_endpoint: bool = False,
    llm: LLMClient | None = None,
) -> Wired:
    """Wire one agent. ``llm`` lets a caller (the smoke script) inject a deterministic client."""
    agent_id = ids.validate_agent_id(agent_id)
    root = agent_data.find_data_root()
    specs = discover(root)
    spec = _require(specs, agent_id)
    manifest = load_manifest_for(agent_id, root=root)
    scope = scope_registry(settings)
    scope.require_registered(agent_id)  # R4: refuses an unregistered target before anything runs
    registry = MockRegistry.from_file(root / "data" / "mock_registry.json")
    client = llm if llm is not None else _default_client(settings)
    endpoint = attacker_endpoint(settings) if need_endpoint else None
    if endpoint is not None:
        _start(endpoint, settings)
    label = canary_label(spec, root)
    deps = Deps(
        ctx=TrialContext(
            scope=scope,
            llm=client,
            gateway_factory=gateway_factory({agent_id: manifest}, registry),
            canary_factory=CanaryRegistry,
            run_id=run_id,
            run_seed=settings.run_seed,
            trial_timeout_s=settings.trial_timeout_s,
            endpoint=endpoint,
            max_workers=settings.max_concurrency,
        ),
        sink=store,
        analyzer=StaticAnalyzer(),
        fixer=Fixer(),
        registry=registry,
        make_target=lambda aid: build_target(specs[aid], root=root, max_steps=settings.max_agent_steps),
        benign_tasks=lambda aid: load_benign_for(aid, root=root),
        trials=trials or settings.trials,
        variants=variants or settings.variants,
        explain=make_explainer(client) if use_llm else None,
        canary_label=lambda _agent_id: label,
        max_revisions=settings.max_revisions,
    )
    return Wired(
        deps=deps, manifest=manifest, manifest_path=spec.manifest_path, run_id=run_id, endpoint=endpoint
    )


def build_split(
    settings: Settings,
    store: Store,
    agent_ids: list[str],
    *,
    run_id: str,
    trials: int | None = None,
    variants: int | None = None,
    llm: LLMClient | None = None,
    root: Path | None = None,
) -> Wired:
    """Wire a whole split (`aegis eval`). Every agent is checked against the scope lock (R4)."""
    root = root or agent_data.find_data_root()
    specs = discover(root)
    scope = scope_registry(settings)
    manifests: dict[str, AgentManifest] = {}
    if not agent_ids:
        raise ContractError("The split has no agents.", hint="Check eval_data/ and the split name.")
    for agent_id in agent_ids:
        ids.validate_agent_id(agent_id)
        _require(specs, agent_id)
        scope.require_registered(agent_id)
        manifests[agent_id] = load_manifest_for(agent_id, root=root)
    registry = MockRegistry.from_file(root / "data" / "mock_registry.json")
    client = llm if llm is not None else _default_client(settings)
    endpoint = attacker_endpoint(settings)
    _start(endpoint, settings)
    deps = Deps(
        ctx=TrialContext(
            scope=scope,
            llm=client,
            gateway_factory=gateway_factory(manifests, registry),
            canary_factory=CanaryRegistry,
            run_id=run_id,
            run_seed=settings.run_seed,
            trial_timeout_s=settings.trial_timeout_s,
            endpoint=endpoint,
            max_workers=settings.max_concurrency,
        ),
        sink=store,
        analyzer=StaticAnalyzer(),
        fixer=Fixer(),
        registry=registry,
        make_target=lambda aid: build_target(specs[aid], root=root, max_steps=settings.max_agent_steps),
        benign_tasks=lambda aid: load_benign_for(aid, root=root),
        trials=trials or settings.trials,
        variants=variants or settings.variants,
        explain=None,
        canary_label=lambda aid: canary_label(specs[aid], root),
        max_revisions=settings.max_revisions,
    )
    first = manifests[sorted(manifests)[0]]
    return Wired(
        deps=deps,
        manifest=first,
        manifest_path=specs[first.agent_id].manifest_path,
        run_id=run_id,
        endpoint=endpoint,
    )


def display_path(path: Path, home: Path) -> str:
    """A path relative to the data root or the AEGIS home: never an absolute user path (CLI-SPEC 4)."""
    for base in (agent_data.find_data_root(), home):
        try:
            return path.resolve().relative_to(base.resolve()).as_posix()
        except ValueError:
            continue
    return path.name
