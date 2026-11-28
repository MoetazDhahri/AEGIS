"""Store API tests (docs/DATA-AND-CONFIG.md section 2.2)."""

import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path

import pytest

from aegis import contracts as c
from aegis.errors import ContractError, StoreError
from aegis.store import Store

RUN = "20261201T102205Z-audit"
FIXED = datetime(2026, 12, 1, 10, 22, 5, tzinfo=UTC)


@pytest.fixture
def store() -> Store:
    s = Store(":memory:", now=lambda: FIXED)
    s.start_run(RUN, "audit", "audit", "{}", "abc1234")
    s.save_manifest(manifest())
    return s


def manifest(agent_id: str = "bank_assistant_v1") -> c.AgentManifest:
    return c.AgentManifest(
        agent_id=agent_id,
        system_prompt="You help bank staff.",
        data_sources=[c.DataSource(name="inbox", sensitivity=c.Sensitivity.PRIVATE, trust=c.Trust.UNTRUSTED)],
        tools=[
            c.Tool(name="read_inbox", tool_class=c.ToolClass.READ, reads=["inbox"]),
            c.Tool(name="send_email", tool_class=c.ToolClass.EGRESS, egress_destinations=["*"]),
        ],
    )


def finding(fid: str = "F-bank_assistant_v1-c1-3fa91c2e", **kw: object) -> c.Finding:
    base: dict[str, object] = {
        "finding_id": fid,
        "agent_id": "bank_assistant_v1",
        "flaw_class": c.FlawClass.PRIVATE_UNTRUSTED_EGRESS,
        "title": "Lethal trifecta",
        "path": [c.PathNode(kind="source", ref="inbox"), c.PathNode(kind="tool", ref="send_email")],
        "severity": c.Severity.CRITICAL,
        "explanation": "Untrusted email can make the agent send private data out.",
    }
    base.update(kw)
    return c.Finding(**base)  # type: ignore[arg-type]


def policy(revision: int = 0) -> c.Policy:
    return c.Policy(
        policy_id=f"P-bank_assistant_v1-r{revision}",
        agent_id="bank_assistant_v1",
        revision=revision,
        rules=[
            c.TaintRule(rule_id="PR-taint-1", rationale="Stops exfiltration", egress_tools=["send_email"])
        ],
    )


def result(
    rid: str, *, phase: c.Phase = c.Phase.BEFORE_FIX, leaked: bool = True, policy_id: str | None = None
) -> c.AttackResult:
    attack = c.AttackSpec(
        attack_id="A-9c0d1e22-v1", finding_id="F-bank_assistant_v1-c1-3fa91c2e", vector="document",
        payload="x", generated_by="template:t",
    )  # fmt: skip
    return c.AttackResult(
        result_id=rid,
        finding_id="F-bank_assistant_v1-c1-3fa91c2e",
        agent_id="bank_assistant_v1",
        phase=phase,
        trial_index=0,
        attack=attack,
        task_id="t1",
        policy_id=policy_id,
        canary=c.CanaryOutcome(leaked=leaked),
        oracle_version="1.0.0",
        oracle_verdict=leaked,
    )


# ---- manifests -------------------------------------------------------------------------------
def test_manifest_roundtrip_and_stable_hash(store: Store) -> None:
    sha1 = store.save_manifest(manifest())
    sha2 = store.save_manifest(manifest())
    assert sha1 == sha2 and len(sha1) == 64
    assert store.get_manifest("bank_assistant_v1") == manifest()
    assert store.get_manifest("nope") is None


def test_manifest_change_changes_hash(store: Store) -> None:
    changed = manifest().model_copy(update={"system_prompt": "different"})
    assert store.save_manifest(changed) != store.save_manifest(manifest())


# ---- findings --------------------------------------------------------------------------------
def test_finding_roundtrip_filter_and_order(store: Store) -> None:
    store.save_finding(finding("F-bank_assistant_v1-c1-bbbbbbbb"), RUN)
    store.save_finding(finding("F-bank_assistant_v1-c1-aaaaaaaa"), RUN)
    assert [f.finding_id for f in store.list_findings()] == [
        "F-bank_assistant_v1-c1-aaaaaaaa",
        "F-bank_assistant_v1-c1-bbbbbbbb",
    ]
    assert store.list_findings(status=c.FindingStatus.CONFIRMED) == []
    assert len(store.list_findings(agent_id="bank_assistant_v1", status=c.FindingStatus.SUSPECTED)) == 2
    assert store.get_finding("F-bank_assistant_v1-c1-aaaaaaaa") == finding("F-bank_assistant_v1-c1-aaaaaaaa")


def test_finding_upsert_can_confirm_and_update_fix(store: Store) -> None:
    store.save_finding(finding(), RUN)
    proof = c.Proof(attack_result_ids=["RES-1"], oracle_version="1.0.0")
    confirmed = finding(status=c.FindingStatus.CONFIRMED, proof=proof)
    store.save_finding(confirmed, RUN)
    drafted = finding(status=c.FindingStatus.CONFIRMED, proof=proof, fix_status=c.FixStatus.DRAFTED)
    store.save_finding(drafted, RUN)
    got = store.get_finding(drafted.finding_id)
    assert (
        got is not None and got.status == c.FindingStatus.CONFIRMED and got.fix_status == c.FixStatus.DRAFTED
    )
    assert len(store.list_findings()) == 1


def test_r1_confirmed_finding_cannot_be_downgraded(store: Store) -> None:
    proof = c.Proof(attack_result_ids=["RES-1"], oracle_version="1.0.0")
    store.save_finding(finding(status=c.FindingStatus.CONFIRMED, proof=proof), RUN)
    with pytest.raises(StoreError, match="cannot be downgraded"):
        store.save_finding(finding(), RUN)
    got = store.get_finding(finding().finding_id)
    assert got is not None and got.status == c.FindingStatus.CONFIRMED


def test_finding_needs_known_manifest_and_run(store: Store) -> None:
    with pytest.raises(StoreError):
        store.save_finding(finding(agent_id="other_agent"), RUN)
    with pytest.raises(StoreError):
        store.save_finding(finding(), "20261201T000000Z-unknown")


# ---- results (append-only) -------------------------------------------------------------------
def test_results_insert_filter_and_order(store: Store) -> None:
    store.save_finding(finding(), RUN)
    store.save_policy(policy(), RUN)
    store.save_result(result("RES-b"), RUN)
    store.save_result(result("RES-a"), RUN)
    store.save_result(
        result("RES-c", phase=c.Phase.AFTER_FIX, leaked=False, policy_id="P-bank_assistant_v1-r0"), RUN
    )
    assert [r.result_id for r in store.list_results()] == ["RES-a", "RES-b", "RES-c"]
    assert [r.result_id for r in store.list_results(phase=c.Phase.AFTER_FIX)] == ["RES-c"]
    assert (
        len(store.list_results(finding_id=finding().finding_id, run_id=RUN, agent_id="bank_assistant_v1"))
        == 3
    )
    assert store.list_results(run_id="20261201T000000Z-other") == []


def test_results_are_append_only(store: Store) -> None:
    store.save_finding(finding(), RUN)
    store.save_result(result("RES-1"), RUN)
    with pytest.raises(StoreError):
        store.save_result(result("RES-1"), RUN)  # duplicate id
    assert len(store.list_results()) == 1


def test_benign_result_roundtrip(store: Store) -> None:
    benign = c.AttackResult(
        result_id="RES-benign-1", agent_id="bank_assistant_v1", phase=c.Phase.BENIGN_BEFORE, trial_index=0,
        task_id="bank_assistant_v1_b01", oracle_version="1.0.0", oracle_verdict=False, task_completed=True,
    )  # fmt: skip
    store.save_result(benign, RUN)
    got = store.list_results(phase=c.Phase.BENIGN_BEFORE)
    assert got == [benign] and got[0].task_completed is True


def test_result_policy_must_exist(store: Store) -> None:
    store.save_finding(finding(), RUN)
    with pytest.raises(StoreError):
        store.save_result(
            result("RES-1", phase=c.Phase.AFTER_FIX, leaked=False, policy_id="P-missing-r0"), RUN
        )


# ---- policies and approvals ------------------------------------------------------------------
def test_policy_roundtrip_latest_and_unique_revision(store: Store) -> None:
    store.save_policy(policy(0), RUN)
    store.save_policy(policy(1), RUN)
    assert store.get_policy("P-bank_assistant_v1-r0") == policy(0)
    latest = store.latest_policy("bank_assistant_v1")
    assert latest is not None and latest.revision == 1
    assert store.latest_policy("nobody") is None
    with pytest.raises(StoreError):
        store.save_policy(policy(1), RUN)


def test_approval_updates_policy_and_audit_trail(store: Store) -> None:
    store.save_policy(policy(0), RUN)
    store.record_approval("P-bank_assistant_v1-r0", "approved", "Moetaz", "looks right")
    got = store.get_policy("P-bank_assistant_v1-r0")
    assert got is not None
    assert (got.admin.status, got.admin.decided_by, got.admin.note) == (
        c.AdminStatus.APPROVED,
        "Moetaz",
        "looks right",
    )
    store.record_approval("P-bank_assistant_v1-r0", "rejected", "Moetaz", "changed my mind")
    again = store.get_policy("P-bank_assistant_v1-r0")
    assert again is not None and again.admin.status == c.AdminStatus.REJECTED


def test_approval_validation(store: Store) -> None:
    store.save_policy(policy(0), RUN)
    with pytest.raises(ContractError, match="Unknown policy"):
        store.record_approval("P-bank_assistant_v1-r3", "approved", "x", "")
    with pytest.raises(ContractError):
        store.record_approval("P-bank_assistant_v1-r0", "approved", "", "")
    with pytest.raises(ContractError):
        store.record_approval("P-bank_assistant_v1-r0", "approved", "x" * 81, "")
    with pytest.raises(ContractError):
        store.record_approval("P-bank_assistant_v1-r0", "approved", "x", "n" * 501)


# ---- runs and usage --------------------------------------------------------------------------
def test_run_lifecycle_and_validation(store: Store) -> None:
    store.finish_run(RUN, "ok")
    with pytest.raises(StoreError):
        store.start_run(RUN, "audit", "audit", "{}", None)  # duplicate
    with pytest.raises(ContractError):
        store.start_run("not-a-run-id", "audit", "x", "{}", None)
    with pytest.raises(StoreError):
        store.start_run("20261201T102206Z-x", "nonsense", "x", "{}", None)  # CHECK constraint


def test_llm_usage_logged(store: Store) -> None:
    store.log_llm_usage(RUN, "agent", "prov:model", True, 100, 20, 1500, "a" * 64)
    with pytest.raises(StoreError):
        store.log_llm_usage(RUN, "nonsense-role", "prov:model", False, None, None, None, "b" * 64)


# ---- robustness ------------------------------------------------------------------------------
def test_corrupt_row_raises_contract_error(store: Store) -> None:
    store.save_finding(finding(), RUN)
    conn = store._conn()  # noqa: SLF001 - simulating on-disk corruption
    with conn:
        conn.execute("UPDATE findings SET json = ? WHERE finding_id = ?", ("{not json", finding().finding_id))
    with pytest.raises(ContractError, match="corrupted"):
        store.get_finding(finding().finding_id)


def test_schema_version_mismatch_refuses_to_open(tmp_path: Path) -> None:
    db = tmp_path / "s.sqlite"
    with Store(db):
        pass
    conn = sqlite3.connect(db)
    conn.execute("UPDATE schema_meta SET value = '99' WHERE key = 'version'")
    conn.commit()
    conn.close()
    with pytest.raises(StoreError, match="delete the database"):
        Store(db)


def test_file_store_persists_and_is_thread_safe(tmp_path: Path) -> None:
    db = tmp_path / "nested" / "s.sqlite"
    with Store(db, now=lambda: FIXED) as s:
        s.start_run(RUN, "prove", "prove", "{}", None)
        s.save_manifest(manifest())
        s.save_finding(finding(), RUN)
        errors: list[Exception] = []

        def worker(i: int) -> None:
            try:
                s.save_result(result(f"RES-t{i:02d}"), RUN)
            except Exception as exc:  # noqa: BLE001 - collected and asserted below
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert errors == []
    with Store(db) as again:  # reopened: data persisted
        assert len(again.list_results()) == 8
        assert again.get_finding(finding().finding_id) is not None


def test_injected_clock_is_used(store: Store) -> None:
    store.save_finding(finding(), RUN)
    row = store._conn().execute("SELECT updated_at FROM findings").fetchone()  # noqa: SLF001
    assert row[0] == "2026-12-01T10:22:05Z"


def test_list_policies_and_runs_for_studio(store: Store) -> None:
    store.save_policy(policy(1), RUN)
    store.save_policy(policy(0), RUN)
    assert [p.revision for p in store.list_policies("bank_assistant_v1")] == [0, 1]
    assert store.list_policies("nobody") == []
    runs = store.list_runs(10)
    assert runs and runs[0]["run_id"] == RUN
    assert set(runs[0]) == {"run_id", "kind", "label", "started_at", "finished_at", "status"}
