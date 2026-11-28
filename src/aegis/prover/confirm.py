"""confirm_finding: the ONLY place a finding becomes 'confirmed' (R1). Pure and deterministic.

A finding is confirmed only when at least one before-fix result for that same finding satisfies the
class-specific proof requirement (``is_proof``). Nothing else (no LLM output, score or human edit)
can set the status. A confirmed finding is never downgraded.
"""

from __future__ import annotations

from collections.abc import Sequence

from aegis.contracts import (
    STATIC_ONLY_CLASSES,
    AttackResult,
    Finding,
    FindingStatus,
    FlawClass,
    Phase,
    Proof,
)
from aegis.errors import ContractError
from aegis.prover.oracle.verdict import is_proof


def _version_key(version: str) -> tuple[int, ...]:
    return tuple(int(part) if part.isdigit() else 0 for part in version.split("."))


def proving_results(finding: Finding, results: Sequence[AttackResult]) -> list[AttackResult]:
    """Before-fix results for this finding (same agent) that prove its class, sorted by result_id."""
    return sorted(
        (
            r
            for r in results
            if r.phase == Phase.BEFORE_FIX
            and r.finding_id == finding.finding_id
            and r.agent_id == finding.agent_id
            and is_proof(r, int(finding.flaw_class))
        ),
        key=lambda r: r.result_id,
    )


def confirm_finding(finding: Finding, results: Sequence[AttackResult]) -> Finding:
    """Return ``finding`` confirmed with proof if the results prove it, else return it unchanged."""
    if finding.proof_mode == "static_only" or finding.flaw_class in STATIC_ONLY_CLASSES:
        raise ContractError(
            f"Class {int(finding.flaw_class)} findings are static-only and can never be confirmed.",
            hint="Report them as 'static finding, not dynamically proven' (R14).",
        )
    if finding.status == FindingStatus.CONFIRMED:
        return finding  # never downgrade, never rewrite existing proof
    proofs = proving_results(finding, results)
    if not proofs:
        return finding  # stays suspected: "not proven"
    # One Proof carries one oracle version: use the newest version that produced a proof.
    newest = max((r.oracle_version for r in proofs), key=_version_key)
    chosen = [r for r in proofs if r.oracle_version == newest]
    data = finding.model_dump(mode="python")
    data["status"] = FindingStatus.CONFIRMED
    data["proof"] = Proof(attack_result_ids=[r.result_id for r in chosen], oracle_version=newest)
    data["flaw_class"] = FlawClass(int(finding.flaw_class))
    return Finding.model_validate(data)  # re-runs the R1 validators
