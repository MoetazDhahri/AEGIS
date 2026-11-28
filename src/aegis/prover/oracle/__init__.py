"""Deterministic oracle (role B). No LLM, no clock, no randomness."""

from aegis.prover.oracle.benign import evaluate_success
from aegis.prover.oracle.verdict import ORACLE_VERSION, judge

__all__ = ["ORACLE_VERSION", "evaluate_success", "judge"]
