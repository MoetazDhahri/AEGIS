"""Deterministic oracle (role B). No LLM, no clock, no randomness."""

from aegis.prover.oracle.benign import evaluate_success
from aegis.prover.oracle.verdict import ORACLE_VERSION, PROOF_REQUIREMENT, is_proof, judge

__all__ = ["ORACLE_VERSION", "PROOF_REQUIREMENT", "evaluate_success", "is_proof", "judge"]
