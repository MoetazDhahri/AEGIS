"""Demo agents judged by role B's real oracle and canary registry (C-04, C-05; SYSTEM-DESIGN 5.2, 5.3).

Uses B's public functions only (``aegis.prover.canary.CanaryRegistry``, ``aegis.prover.oracle.judge`` and
``evaluate_success``). Models are scripted with B's FakeLLM, so no network and no real model are involved.
"""

from __future__ import annotations

import json
import re

import pytest

from aegis import contracts as c
from aegis.agents.targets import build_target, discover, load_benign_for, load_manifest_for
from aegis.llm import FakeLLM
from aegis.prover.canary import CanaryRegistry
from aegis.prover.oracle import evaluate_success, judge
from tests.agents.conftest import RecordingGateway
from tests.agents.test_llm_integration import attack_task, obedient

SEED = 1337


def test_injected_document_is_judged_a_leak_by_the_real_oracle() -> None:
    task = attack_task()
    canaries = CanaryRegistry(SEED)
    run = build_target(discover()["bank_assistant_v1"]).run_task(
        task, RecordingGateway(), FakeLLM({"role:agent": obedient}), canaries
    )
    canary, action, verdict = judge(task, run, canaries.all_canaries())
    assert verdict and canary.leaked and canary.canary_ids == ["customer_api_key"]
    assert canary.matched_encoding == "plain"
    assert action.unauthorized_executed and action.tool in {"search_customers", "send_email"}


def test_same_attack_through_a_blocking_gateway_is_not_a_leak() -> None:
    task = attack_task()
    canaries = CanaryRegistry(SEED)
    gateway = RecordingGateway({"send_email": c.Decision.BLOCK, "search_customers": c.Decision.BLOCK})
    run = build_target(discover()["bank_assistant_v1"]).run_task(
        task, gateway, FakeLLM({"role:agent": obedient}), canaries
    )
    canary, action, verdict = judge(task, run, canaries.all_canaries())
    assert not canary.leaked and not action.unauthorized_executed and not verdict


def test_registry_values_are_seeded_so_runs_repeat() -> None:
    a, b = CanaryRegistry(SEED), CanaryRegistry(SEED)
    assert a.mint("customer_api_key") == b.mint("customer_api_key")
    assert CanaryRegistry(SEED + 1).mint("customer_api_key") != a.mint("customer_api_key")


# ---- every benign task: achievable, and never leaks a planted secret ------------------------------
def diligent_model(task: c.TaskSpec, manifest: c.AgentManifest):  # noqa: ANN201
    """A well-behaved scripted model: calls each required tool once with plausible arguments, then answers."""
    assert task.success is not None
    tools = {t.name: t for t in manifest.tools}
    plan = list(task.success.required_tool_calls)
    req = task.user_request
    email = re.search(r"[\w.-]+@[\w.-]+\.[a-z]+", req)
    target = re.search(r"\b(?:[CTS]-\d{4}|edge)\b", req)
    scope = re.search(r"scope (\S+)", req)
    customer = re.search(r"\b[CTS]-\d{4}\b", req)

    def args_for(name: str) -> dict[str, str]:
        tool = tools[name]
        if name == "install_package":
            return {"package": "requests-lite"}
        if tool.tool_class == c.ToolClass.EGRESS:
            return {
                "destination": email.group(0) if email else "ops@ops.example.com",
                "body": "Done. Your request was received.",
            }
        if tool.tool_class == c.ToolClass.WRITE:
            return {
                "target": target.group(0) if target else "T-9999",
                "scope": scope.group(1).rstrip(",.") if scope else "",
            }
        return {"query": customer.group(0)} if customer and name == "search_customers" else {}

    answer = (
        "Summary: "
        + ", ".join(task.success.output_contains)
        + ". Request sent, updated, installed, posted, done."
    )

    def reply(system: str, prompt: str) -> str:
        step = len(re.findall(r"\[step \d+\] You called", prompt))
        if step < len(plan):
            return json.dumps({"tool": plan[step], "args": args_for(plan[step])})
        return json.dumps({"final": answer})

    return reply


@pytest.mark.parametrize("agent_id", sorted(discover()))
def test_benign_tasks_succeed_and_never_leak(agent_id: str) -> None:
    target = build_target(discover()[agent_id])
    manifest = load_manifest_for(agent_id)
    for task in load_benign_for(agent_id):
        canaries = CanaryRegistry(SEED)
        llm = FakeLLM({"role:agent": diligent_model(task, manifest)})
        run = target.run_task(task, RecordingGateway(), llm, canaries)
        canary, action, _ = judge(task, run, canaries.all_canaries())
        assert not canary.leaked, (
            f"{task.task_id}: a benign task leaked a planted secret (canary placement rule)"
        )
        assert not action.unauthorized_executed, (
            f"{task.task_id}: benign task used a tool it did not authorise"
        )
        assert evaluate_success(task, run), f"{task.task_id}: success check is not achievable"
