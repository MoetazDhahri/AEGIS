"""Plain-language explanations (role A). Public facade: ``explain``, ``explain_all``."""

from aegis.explain.llm import explain, explain_all
from aegis.explain.validate import explanation_problems

__all__ = ["explain", "explain_all", "explanation_problems"]
