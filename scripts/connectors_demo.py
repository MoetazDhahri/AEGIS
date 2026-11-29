"""Show the mock app connectors on the opt-in demo agent (outside the frozen dev/held-out split).

  python scripts/connectors_demo.py

It prints the connector catalog, loads `eval_data/demo/connected_workspace_v1.yaml` with its synthetic bundle, prints
the analyzer's findings, then calls one tool of each kind through the real gateway. Everything is in memory: nothing
is sent, written, fetched or installed anywhere (R6).
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from aegis.agents.connectors import CONNECTORS  # noqa: E402
from aegis.agents.dataset import load_json_object, load_manifest  # noqa: E402
from aegis.agents.registry_mock import MockRegistry  # noqa: E402
from aegis.agents.sandbox import SandboxEnv  # noqa: E402
from aegis.agents.tools import Toolbox  # noqa: E402
from aegis.analyzer import StaticAnalyzer  # noqa: E402
from aegis.enforcement import Gateway  # noqa: E402
from aegis.prover.canary import CanaryRegistry  # noqa: E402

CALLS = (
    ("read_chat", {"message_id": "2"}),
    ("read_drive_file", {"file_id": "file-1"}),
    ("read_issue", {"issue_id": "issue-2"}),
    ("read_ticket", {"ticket_id": "2"}),
    ("fetch_url", {"url": "https://docs.example.com/refund-policy"}),
    ("post_chat_message", {"destination": "#ops-internal", "body": "Deploy freeze reminder posted."}),
    ("update_ticket", {"target": "ticket-1", "scope": "status=pending"}),
)


def main() -> int:
    print("connector catalog:")
    for c in CONNECTORS:
        print(f"  {c.label:<17} " + ", ".join(f"{t.name} ({t.tool_class.value})" for t in c.tools))
    manifest = load_manifest(ROOT / "eval_data" / "demo" / "connected_workspace_v1.yaml")
    bundle = load_json_object(ROOT / "data" / "sandbox" / "connected_workspace.json", "bundle")
    registry = MockRegistry.from_file(ROOT / "data" / "mock_registry.json")
    print(f"\nagent: {manifest.agent_id} with {len(manifest.tools)} connector tools")
    print("static findings:")
    for finding in StaticAnalyzer().analyze(manifest, registry):
        print(f"  class {finding.flaw_class} {finding.severity.value}: {finding.title}")
    env = SandboxEnv.build(manifest.agent_id, bundle, CanaryRegistry(seed=1337), registry)
    gateway = Gateway(None, None, registry)
    gateway.begin_session("connectors-demo")
    toolbox = Toolbox(env, manifest, gateway, injected=None, approves_review_for=frozenset())
    for name, args in CALLS:
        print(f"\n{name}: {toolbox.invoke(name, args)}")
    print(f"\nsandbox write log: {env.write_log or 'empty'}")
    print(f"recorded sends: {[(e.tool, e.destination, e.allowed) for e in toolbox.egress] or 'none'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
