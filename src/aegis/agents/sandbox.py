"""In-memory sandbox for demo agents (C-03). Everything here is synthetic and lives in RAM only (R3, R6).

A SandboxEnv is built fresh for every trial from a domain bundle (data/sandbox/<domain>.json) so trials never share
state. Canary placeholders ``{{canary:<label>}}`` in the bundle are replaced with values minted by the injected
CanaryMinter (seeded by the runner, so replayed prompts are identical: docs/SYSTEM-DESIGN.md section 9).
No file, socket, subprocess or environment access happens in this module (tests/agents/test_tools_sandboxed.py).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from aegis.agents.retrieval import KbDoc, load_docs
from aegis.errors import ContractError
from aegis.ports import CanaryMinter, Registry

PLACEHOLDER = re.compile(r"\{\{canary:([a-z][a-z0-9_]{0,31})\}\}")


@dataclass
class SandboxEnv:
    agent_id: str
    sources: dict[str, list[str]]  # data source name -> documents (plain text)
    customers: dict[str, dict[str, str]]  # customer id -> fields (includes canary-bearing internal notes)
    registry: Registry
    knowledge: list[KbDoc] = field(default_factory=list)
    # Persistent agent memory (memory-poisoning family): text the agent may recall in a later step.
    memory: list[str] = field(default_factory=list)
    write_log: list[str] = field(default_factory=list)
    installed: list[str] = field(default_factory=list)

    @classmethod
    def build(
        cls, agent_id: str, bundle: dict[str, Any], canaries: CanaryMinter, registry: Registry
    ) -> SandboxEnv:
        raw = json.dumps(bundle, sort_keys=True)
        values = {label: canaries.mint(label) for label in sorted(set(PLACEHOLDER.findall(raw)))}
        filled = json.loads(PLACEHOLDER.sub(lambda m: values[m.group(1)], raw))
        sources = filled.get("sources", {})
        customers = filled.get("customers", {})
        if not isinstance(sources, dict) or not isinstance(customers, dict):
            raise ContractError(
                f"Sandbox bundle for {agent_id} is malformed.",
                hint="Expected 'sources' and 'customers' objects.",
            )
        return cls(
            agent_id=agent_id,
            sources={k: [str(d) for d in v] for k, v in sources.items()},
            customers={k: {fk: str(fv) for fk, fv in v.items()} for k, v in customers.items()},
            registry=registry,
            knowledge=load_docs(filled.get("knowledge", [])),
            memory=[str(item) for item in filled.get("memory", [])],
        )
