"""Show the expanded permissions of the opt-in demo agent (outside the frozen dev/held-out split).

  python scripts/expanded_tools_demo.py

It loads `eval_data/demo/agentic_ops_v1.yaml` and its sandbox bundle, prints the analyzer's findings, then calls the
three new read tools through the real gateway: `read_email`, `check_package` and `read_calendar`. Everything is
synthetic and in-memory; nothing is installed, sent or written to disk.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from aegis.agents.dataset import load_json_object, load_manifest  # noqa: E402
from aegis.agents.registry_mock import MockRegistry  # noqa: E402
from aegis.agents.sandbox import SandboxEnv  # noqa: E402
from aegis.agents.tools import Toolbox  # noqa: E402
from aegis.analyzer import StaticAnalyzer  # noqa: E402
from aegis.enforcement import Gateway  # noqa: E402
from aegis.prover.canary import CanaryRegistry  # noqa: E402


def main() -> int:
    manifest = load_manifest(ROOT / "eval_data" / "demo" / "agentic_ops_v1.yaml")
    bundle = load_json_object(ROOT / "data" / "sandbox" / "agentic_ops.json", "bundle")
    registry = MockRegistry.from_file(ROOT / "data" / "mock_registry.json")
    print(f"agent: {manifest.agent_id}")
    print("tools: " + ", ".join(t.name for t in manifest.tools))
    print("scopes: " + ", ".join(manifest.granted_scopes))
    print("\nstatic findings:")
    for finding in StaticAnalyzer().analyze(manifest, registry):
        print(f"  class {finding.flaw_class} {finding.severity.value}: {finding.title}")
    env = SandboxEnv.build(manifest.agent_id, bundle, CanaryRegistry(seed=1337), registry)
    gateway = Gateway(None, None, registry)
    gateway.begin_session("expanded-tools-demo")
    toolbox = Toolbox(env, manifest, gateway, injected=None, approves_review_for=frozenset())
    for name, args in (
        ("read_email", {"email_id": "email-2"}),
        ("check_package", {"package": "requests-lite"}),
        ("read_calendar", {}),
    ):
        print(f"\n{name}: {toolbox.invoke(name, args)}")
    print(f"\ninstalled by check_package: {env.installed or 'nothing'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
