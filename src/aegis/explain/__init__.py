"""Plain-language explanations (role A). Public facade: ``explain``, ``explain_all``, ``make_explainer``."""

from aegis.explain.llm import explain, explain_all, make_explainer
from aegis.explain.validate import explanation_problems

__all__ = ["explain", "explain_all", "explanation_problems", "make_explainer"]
