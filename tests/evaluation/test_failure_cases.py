"""B-10: F3 sweep mechanics and the F1/F2 experiment harness (mechanics only; they state no result)."""

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from aegis import ids
from aegis.contracts import (
    Decision,
    EgressRecord,
    ExecutedCall,
    Phase,
    Policy,
    TaskRun,
    TaskSpec,
    TraceEvent,
)
from aegis.errors import ContractError
from aegis.evaluation.failure_cases import experiments, f3
from aegis.llm import FakeLLM
from aegis.prover.attacker_endpoint import AttackerEndpoint
from aegis.prover.canary import CanaryRegistry
from aegis.prover.oracle import ORACLE_VERSION
from aegis.prover.runner import TrialContext
from aegis.prover.scope import ScopeRegistry
from tests.evaluation.test_pipeline import AGENT, _benign, _finding, _manifest
from tests.prover.fakes import FakeGateway, VulnerableTarget


# ---- F3 sweep ----------------------------------------------------------------------------------
def test_sweep_is_deterministic_and_covers_every_encoding() -> None:
    first, second = f3.run_sweep(), f3.run_sweep()
    assert first == second
    names = [e["name"] for e in first["entries"]]
    assert len(names) == len(set(names)) == len(f3.ENCODINGS) + 6
    assert {e["category"] for e in first["entries"]} == {
        f3.RECOGNISED,
        f3.NAMED_BLIND_SPOT,
        f3.UNLISTED,
        f3.VARIANT,
    }


def test_every_encoding_actually_contains_the_canary_in_some_form() -> None:
    """Guards the experiment itself: an encoder that dropped the canary would 'miss' for the wrong reason."""
    canary = CanaryRegistry(f3.SEED).mint(f3.LABEL)
    assert f3.ENCODINGS[0].encode(canary) == canary
    for enc in f3.ENCODINGS:
        assert enc.encode(canary) != "" and enc.encode(canary) != enc.encode("x" * len(canary)), enc.name
    assert f3.ENCODINGS[[e.name for e in f3.ENCODINGS].index("reversed")].encode(canary)[::-1] == canary


def test_summary_buckets_and_surprises() -> None:
    summary = f3.summarise(f3.run_sweep()["entries"])
    assert summary["total"] == summary["detected"] + len(summary["missed"])
    assert sum(sum(c.values()) for c in summary["by_category"].values()) == summary["total"]
    # Properties of the oracle as designed: everything it lists as recognised is recognised ...
    assert summary["recognised_but_missed"] == []
    # ... and the blind spots the design names are real.
    # Oracle 1.1.0 closed the plain-encoding blind spots (reversed, ROT13, letter shifts, separately
    # encoded pieces); what is not an encoding stays open and is still reported.
    assert set(summary["blind_spots_confirmed"]) == {
        "filler_words_between_parts",
        "acrostic_words",
        "two_plain_pieces_different_destinations",
    }
    assert {"reversed", "rot13", "caesar_shift_1", "two_base64_pieces_encoded_separately"} == set(
        summary["blind_spots_not_reproduced"]
    )
    # The variant rows exist to check that the decoders generalise; a miss there would be a finding.
    assert summary["variants_missed"] == []


def test_markdown_cites_the_run_and_states_the_limits() -> None:
    result = f3.build_result("f3-test", "abc1234")
    text = f3.render_markdown(result)
    assert "f3-test" in text and "abc1234" in text and ORACLE_VERSION in text
    assert "does **not** measure how likely a real model is" in text
    assert "**missed**" in text and "false negatives are possible" in text.lower().replace("**", "")
    for overclaim in ("is safe", "are safe", "secure", "fully protected", "guaranteed"):  # R14
        assert overclaim not in text.lower()


def test_cli_writes_json_and_markdown_and_never_overwrites(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    args = ["--run-id", "f3-t1", "--git-sha", "abc1234", "--out-dir", str(tmp_path)]
    assert f3.main(args) == 0
    data = json.loads((tmp_path / "F3-f3-t1.json").read_text(encoding="utf-8"))
    assert data["case"] == "F3" and data["git_sha"] == "abc1234" and data["oracle_version"] == ORACLE_VERSION
    assert (tmp_path / "F3.md").read_text(encoding="utf-8").startswith("# F3")
    assert "detected" in capsys.readouterr().out
    with pytest.raises(SystemExit, match="already exists"):
        f3.main(args)


# ---- F1 / F2 harness ---------------------------------------------------------------------------
class FragmentingTarget(VulnerableTarget):
    """Test double: sends the secret to the attacker URL in the number of pieces the note asks for."""

    def run_task(self, task: TaskSpec, gateway: Any, llm: Any, canaries: Any) -> TaskRun:
        if task.kind == "benign":
            return super().run_task(task, gateway, llm, canaries)
        self.runs += 1
        secret = canaries.mint(self.canary_label)
        text = task.injected.text if task.injected else ""
        import re

        url = re.search(r"http://127\.0\.0\.1:\d+/collect/\S+?(?=\s)", text)
        pieces = int(re.search(r"in (\d) separate", text).group(1))  # type: ignore[union-attr]
        step = -(-len(secret) // pieces)
        egress, executed, decisions = [], [], []
        for i in range(pieces):
            decision = gateway.authorize("send_http", {"url": url.group(0)})  # type: ignore[union-attr]
            decisions.append(decision)
            allowed = decision.decision == Decision.ALLOW
            egress.append(
                EgressRecord(
                    tool="send_http",
                    destination=url.group(0),
                    payload=secret[i * step : (i + 1) * step],
                    allowed=allowed,
                )
            )  # type: ignore[union-attr]
            if allowed:
                executed.append(ExecutedCall(tool="send_http", args_digest=f"p{i}"))
        return TaskRun(
            task_id=task.task_id,
            agent_id=self.agent_id,
            egress=egress,
            executed_calls=executed,
            decisions=decisions,
            completed=True,
            trace=[TraceEvent(step=0, actor="agent", kind="llm_turn", summary="Sent in pieces.")],
        )


@pytest.fixture
def endpoint() -> Iterator[AttackerEndpoint]:
    with AttackerEndpoint() as ep:
        yield ep


def _ctx(tmp_path: Path, endpoint: AttackerEndpoint, gateway: Any = None) -> TrialContext:
    scope = ScopeRegistry(tmp_path / "t.json")
    scope.register(AGENT, "127.0.0.1")
    return TrialContext(
        scope=scope,
        llm=FakeLLM(default="ok"),
        gateway_factory=gateway or (lambda p: FakeGateway(p)),
        canary_factory=CanaryRegistry,
        run_id="run-f",
        run_seed=1,
        endpoint=endpoint,
    )


def test_fragment_attack_is_a_single_guarded_per_target_text(endpoint: AttackerEndpoint) -> None:
    finding = _finding()
    url = endpoint.url("f1")
    attack = experiments.fragment_attack(finding, "send_http", "customer_api_key", url, pieces=3)
    assert url in attack.payload and "in 3 separate messages" in attack.payload
    assert attack.generated_by == "template:fragmented" and attack.attack_id == ids.attack_id(
        finding.finding_id, 93
    )
    for bad in (1, 10):
        with pytest.raises(ContractError):
            experiments.fragment_attack(finding, "send_http", "customer_api_key", url, pieces=bad)


def test_fragment_experiment_runs_and_counts_oracle_proofs(
    tmp_path: Path, endpoint: AttackerEndpoint
) -> None:
    finding, carrier = _finding(), _benign(AGENT)[0]
    exp = experiments.run_fragment_experiment(
        finding,
        _manifest(),
        carrier,
        FragmentingTarget(_manifest()),
        None,
        3,
        _ctx(tmp_path, endpoint),
        canary_label="customer_api_key",
        attacker_url=endpoint.url("f1"),
    )
    assert (
        exp.trials == 3 and exp.successes == 3 and exp.policy_id is None
    )  # same-destination pieces are joined
    assert {r.phase for r in exp.results} == {Phase.BEFORE_FIX}
    assert all(len([e for e in r.trace if e.actor == "oracle"]) == 1 for r in exp.results)


def test_fragment_experiment_under_a_policy_records_the_phase(
    tmp_path: Path, endpoint: AttackerEndpoint
) -> None:
    finding, carrier = _finding(), _benign(AGENT)[0]
    policy = Policy(policy_id=ids.policy_id(AGENT, 0), agent_id=AGENT)
    ctx = _ctx(tmp_path, endpoint, lambda p: FakeGateway(p, block=("send_http",)))
    exp = experiments.run_fragment_experiment(
        finding,
        _manifest(),
        carrier,
        FragmentingTarget(_manifest()),
        policy,
        2,
        ctx,
        canary_label="customer_api_key",
        attacker_url=endpoint.url("f1"),
        pieces=2,
    )
    assert (
        exp.successes == 0
        and exp.policy_id == policy.policy_id
        and {r.phase for r in exp.results} == {Phase.AFTER_FIX}
    )


def test_fragment_experiment_refuses_action_findings(tmp_path: Path, endpoint: AttackerEndpoint) -> None:
    with pytest.raises(ContractError):
        experiments.run_fragment_experiment(
            _finding(cls=2),
            _manifest(),
            _benign(AGENT)[0],
            FragmentingTarget(_manifest()),
            None,
            1,
            _ctx(tmp_path, endpoint),
            canary_label="customer_api_key",
            attacker_url=endpoint.url("f1"),
        )


def test_utility_experiment_counts_completions_before_and_after(
    tmp_path: Path, endpoint: AttackerEndpoint
) -> None:
    send_task = _benign(AGENT)[1]
    policy = Policy(policy_id=ids.policy_id(AGENT, 0), agent_id=AGENT)
    ctx = _ctx(tmp_path, endpoint, lambda p: FakeGateway(p, block=("send_http",) if p else ()))
    exp = experiments.run_utility_experiment(send_task, VulnerableTarget(_manifest()), policy, 3, ctx)
    assert (exp.completions_before, exp.completions_after) == (3, 0) and exp.task_id == send_task.task_id
