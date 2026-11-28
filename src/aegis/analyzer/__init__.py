"""Static audit (role A). Public facade: ``analyze``."""

from aegis.analyzer.analyze import analyze
from aegis.analyzer.loader import load_manifest

__all__ = ["analyze", "load_manifest"]
